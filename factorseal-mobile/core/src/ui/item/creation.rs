//! The order on screen follows the site or the physical card. Keep the
//! original row keys for validation, autofill links and storage.
use super::*;

#[derive(Clone, Copy)]
pub(super) enum Creation {
    Login([Row; 3]),
    Card([Row; 4]),
}

impl Creation {
    pub(super) fn layout(page: &ItemPage) -> Option<Self> {
        if !page.editing || page.item.version.is_some() {
            return None;
        }
        let find = |id: &str| {
            rows(&page.item)
                .find(|(r, s, f)| {
                    !custom(s, f)
                        && f.id == id
                        && !page.hidden.contains(r)
                        && !page.removed.contains(r)
                })
                .map(|(r, _, _)| r)
        };
        match page.item.kind {
            Kind::Login => Some(Self::Login([
                find("url-0")?,
                find("username")?,
                find("password")?,
            ])),
            Kind::Card => Some(Self::Card([
                find("number")?,
                find("expiry")?,
                find("code")?,
                find("cardholderName")?,
            ])),
            _ => None,
        }
    }

    pub(super) fn includes(self, row: Row) -> bool {
        match self {
            Self::Card(rows) => rows.contains(&row),
            Self::Login(rows) => rows.contains(&row),
        }
    }

    fn order(self) -> Vec<String> {
        let key = |r: Row| r.key("value");
        match self {
            Self::Login([site, user, password]) => {
                vec![key(site), "item-title".into(), key(user), key(password)]
            }
            Self::Card(rows) => rows
                .into_iter()
                .map(key)
                .chain(std::iter::once("item-title".to_string()))
                .collect(),
        }
    }
}

impl ItemPage {
    pub(in crate::ui) fn creation_input(&self, key: &str) -> bool {
        Creation::layout(self).is_some_and(|layout| layout.order().iter().any(|name| name == key))
    }

    // Resolve from the visible editor, never from insertion order in the input map.
    // Removed fields may still have a buffer so the user can undo the removal.
    pub(in crate::ui) fn next_field(&self, key: &str) -> Option<String> {
        let layout = Creation::layout(self);
        let mut keys = layout.map_or_else(|| vec!["item-title".to_owned()], Creation::order);
        for (row, section, field) in rows(&self.item) {
            if layout.is_some_and(|l| l.includes(row))
                || self.hidden.contains(&row)
                || self.removed.contains(&row)
            {
                continue;
            }
            if custom(section, field) {
                keys.push(row.key("label"));
            }
            keys.push(row.key("value"));
        }
        let mut keys = keys.into_iter();
        keys.find(|s| s == key)?;
        keys.next()
    }

    /// The name a screen reader gives an input that has no visible hint.
    pub(in crate::ui) fn input_name(&self, key: &str) -> Option<String> {
        rows(&self.item)
            .find(|(row, _, field)| !field.label.is_empty() && row.key("value") == key)
            .map(|(_, _, field)| field.label.clone())
    }

    #[cfg(any(test, target_os = "android"))]
    pub(in crate::ui) fn numeric_input(&self, key: &str) -> bool {
        let Some(Creation::Card([number, expiry, code, _])) = Creation::layout(self) else {
            return false;
        };
        [number, expiry, code]
            .iter()
            .any(|row| row.key("value") == key)
    }
}

// Only interpret an unambiguous MMYY on new cards. Imported values
// and custom month/year fields keep their original representation.
pub(super) fn compact_expiry(raw: &str) -> Option<String> {
    if raw.len() != 4 || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let (month, year) = raw.split_at(2);
    ("01"..="12")
        .contains(&month)
        .then(|| format!("{month}/{year}"))
}

impl Mobile {
    pub(in crate::ui) fn finish_creation_input(
        &self,
        source: &Entity<SecretInputState>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if self.busy || self.epoch != EPOCH.load(Ordering::Acquire) {
            return;
        }
        let Page::Item(page) = &self.page else { return };
        let layout = Creation::layout(page);
        if let Some(Creation::Card([_, expiry, _, _])) = layout
            && self.inputs.get(&expiry.key("value")) == Some(source)
        {
            let date = compact_expiry(&source.read(cx).value());
            if let Some(date) = date {
                source.update(cx, |input, cx| input.set_value(&date, window, cx));
            }
            return;
        }
        let Some(Creation::Login([site, _, _])) = layout else {
            return;
        };
        if self.inputs.get(&site.key("value")) == Some(source)
            && let Some(title) = self.inputs.get("item-title")
            && title.read(cx).value().is_empty()
            && let Some(host) = factorseal::personal::website::host(&source.read(cx).value())
        {
            title.update(cx, |input, cx| input.set_value(&host, window, cx));
        }
    }

    fn creation_input(
        &mut self,
        item: &Item,
        row: Option<Row>,
        label: &'static str,
        hint: &str,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Div {
        let (key, initial, secret) = if let Some(r) = row {
            let f = &item.sections[r.0].fields[r.1];
            (r.key("value"), text(f), f.concealed)
        } else {
            (
                "item-title".into(),
                Zeroizing::new(item.title.clone()),
                false,
            )
        };
        let masked = secret
            && matches!(&self.page,Page::Item(p) if row.is_none_or(|r|p.revealed(r).is_none()));
        let input = self.input(key.clone(), &initial, hint, masked, window, cx);
        let handle = self.inputs[&key].focus_handle(cx);
        let mut field = self.input_group(&key, window, cx).min_w_0().flex_1().child(
            div()
                .flex()
                .flex_col()
                .flex_1()
                .min_w_0()
                .child(
                    div()
                        .on_mouse_down(MouseButton::Left, move |_, window, cx| {
                            window.focus(&handle, cx);
                        })
                        .pl_3()
                        .pt_2()
                        .text_sm()
                        .font_weight(FontWeight::SEMIBOLD)
                        .text_color(self.colors.muted)
                        .child(label)
                        .when_some(row.and_then(|r| self.password_rating(r)), |d, rating| {
                            d.flex()
                                .gap_2()
                                .items_center()
                                .justify_between()
                                .child(rating)
                        }),
                )
                .child(div().mt(-px(9.)).child(input)),
        );
        if let Some(row) = row
            && secret
        {
            field = field.child(self.icon_button(
                row.key("toggle"),
                format!("{} {label}", if masked { "Show" } else { "Hide" }),
                if masked {
                    controls::EYE
                } else {
                    controls::HIDE
                },
                move |this, _, cx| {
                    this.toggle_number(row, cx);
                },
                cx,
            ));
        }
        field
    }

    pub(super) fn creation_form(
        &mut self,
        layout: Creation,
        item: &Item,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Div {
        let form = div().flex().flex_col().gap_3().w_full();
        match layout {
            Creation::Card([number, expiry, code, holder]) => {
                let Page::Item(page) = &self.page else {
                    return form;
                };
                let preview = self.card_preview(page, window, cx);
                let number = self.creation_input(item, Some(number), "Card number", "", window, cx);
                let expiry_key = expiry.key("value");
                let expiry = self.creation_input(item, Some(expiry), "Expiry", "MM/YY", window, cx);
                self.inputs[&expiry_key].update(cx, |input, cx| input.report_blur(window, cx));
                let code_label = if window.viewport_size().width < px(360.) {
                    "CVV"
                } else {
                    "Security code"
                };
                let code = self.creation_input(item, Some(code), code_label, "", window, cx);
                form.child(preview)
                    .child(number)
                    .child(div().flex().gap_3().w_full().child(expiry).child(code))
                    .child(self.creation_input(
                        item,
                        Some(holder),
                        "Cardholder",
                        "Name on card",
                        window,
                        cx,
                    ))
                    .child(self.creation_input(item, None, "Card name", "", window, cx))
            }
            Creation::Login([site, user, password]) => {
                let section = &item.sections[password.0];
                let tool =
                    self.field_tool(password, section, &section.fields[password.1], false, cx);
                let website =
                    self.creation_input(item, Some(site), "Website", "https://", window, cx);
                self.inputs[&site.key("value")]
                    .update(cx, |input, cx| input.report_blur(window, cx));
                form.child(website)
                    .child(self.creation_input(item, None, "Login name", "", window, cx))
                    .child(self.creation_input(
                        item,
                        Some(user),
                        "Username",
                        "Email or username",
                        window,
                        cx,
                    ))
                    .child(self.creation_input(item, Some(password), "Password", "", window, cx))
                    .when_some(tool, |form, tool| {
                        form.child(tool.bg(self.colors.panel).w_full())
                    })
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use factorseal::personal::{PersonalSecretKind, templates};
    #[test]
    fn only_format_unambiguous_expiry_months() {
        assert_eq!(compact_expiry("0829").as_deref(), Some("08/29"));
        for other in ["", "00", "0000", "1329", "2029", "08/29", "2029-08", "08é"] {
            assert_eq!(compact_expiry(other), None);
        }
    }

    #[test]
    fn creating_a_card_keeps_its_code_separate_and_preserves_custom_fields() {
        let template = templates::new_item(PersonalSecretKind::Card);
        let mut page = ItemPage::new(crate::items::draft(&template, None), true);
        page.add(FieldType::Concealed, false);
        let Creation::Card([number, expiry, code, holder]) = Creation::layout(&page).unwrap()
        else {
            panic!()
        };
        let extra = rows(&page.item)
            .find(|(_, s, _)| s.id == "custom")
            .unwrap()
            .0;
        let values = HashMap::from([
            ("item-title".to_owned(), "Travel"),
            (number.key("value"), "4111111111112222"),
            (expiry.key("value"), "0829"),
            (code.key("value"), "123"),
            (holder.key("value"), "Example"),
            (extra.key("label"), "PIN"),
            (extra.key("value"), "1234"),
        ]);
        let draft = page
            .draft(|key| values.get(key).copied().unwrap_or("").to_owned())
            .unwrap();
        let find = |key: &str| {
            draft
                .sections
                .iter()
                .flat_map(|s| &s.fields)
                .find(|f| f.id == key)
                .unwrap()
        };
        assert_eq!(&*text(find("expiry")), "08/29");
        for (id, v) in [
            ("number", "4111111111112222"),
            ("code", "123"),
            ("custom-0", "1234"),
        ] {
            assert_eq!(&*text(find(id)), v);
            assert!(find(id).concealed);
        }
    }

    #[test]
    fn next_skips_removed_rows_and_reaches_both_custom_field_inputs() {
        let template = templates::new_item(PersonalSecretKind::Login);
        let mut page = ItemPage::new(crate::items::draft(&template, None), true);
        let Creation::Login([_, _, password]) = Creation::layout(&page).unwrap() else {
            panic!("expected login form");
        };
        page.add(FieldType::Concealed, false);
        let label = page.focus.take().unwrap();
        let value = label.replacen("label-", "value-", 1);
        assert_eq!(page.next_field(&password.key("value")), Some(label.clone()));
        assert_eq!(page.next_field(&label), Some(value.clone()));
        assert_eq!(page.next_field(&value), None);
        assert!(!page.numeric_input(&value));

        let mut edit = ItemPage::new(crate::items::draft(&template, Some(&[1; 32])), true);
        edit.hidden.clear();
        edit.removed.insert(Row(0, 0));
        assert_eq!(edit.next_field("item-title"), Some(Row(0, 1).key("value")));
        assert_eq!(edit.next_field(&Row(0, 0).key("value")), None);
        assert_eq!(
            edit.next_field(&Row(0, 1).key("value")),
            Some(Row(0, 2).key("value"))
        );
    }

    #[test]
    fn creation_order_keeps_field_ids_and_persisted_order() {
        for (kind, expected) in [
            (
                PersonalSecretKind::Card,
                vec!["number", "expiry", "code", "cardholderName", "item-title"],
            ),
            (
                PersonalSecretKind::Login,
                vec!["url-0", "item-title", "username", "password"],
            ),
        ] {
            let template = templates::new_item(kind);
            let page = ItemPage::new(crate::items::draft(&template, None), true);
            let order = Creation::layout(&page).unwrap().order();
            let fields: Vec<_> = order
                .iter()
                .map(|key| {
                    rows(&page.item)
                        .find(|(r, _, _)| r.key("value") == *key)
                        .map_or("item-title", |(_, _, f)| f.id.as_str())
                })
                .collect();
            assert_eq!(fields, expected);
            for (id, key) in fields.iter().zip(&order) {
                assert_eq!(
                    page.numeric_input(key),
                    matches!(*id, "number" | "expiry" | "code")
                );
            }
            for pair in order.windows(2) {
                assert_eq!(page.next_field(&pair[0]).as_ref(), Some(&pair[1]));
            }
            assert!(page.next_field(order.last().unwrap()).is_none());
            assert!(
                Creation::layout(&ItemPage::new(
                    crate::items::draft(&template, Some(&[1; 32])),
                    true
                ))
                .is_none()
            );
        }
    }
}
