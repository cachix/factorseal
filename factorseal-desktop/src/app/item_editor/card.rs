use std::sync::LazyLock;

use gpui::{Image, ImageFormat, ObjectFit, img, rgb, rgba};
use serde_json::Value;

use super::*;
use personal_detail::{card_number_text, short_year};

static PATTERN: LazyLock<Arc<Image>> = LazyLock::new(|| {
    Arc::new(Image::from_bytes(
        ImageFormat::Svg,
        include_bytes!("../../../../platform/gpui/card.svg").to_vec(),
    ))
});

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::app) enum Part {
    Number,
    Holder,
    Expiry,
    Month,
    Year,
}

impl Part {
    fn id(self) -> &'static str {
        match self {
            Self::Number => "number",
            Self::Holder => "cardholderName",
            Self::Expiry => "expiry",
            Self::Month => "expMonth",
            Self::Year => "expYear",
        }
    }

    fn row<V>(self, draft: &Draft<V>) -> Option<&Row<V>> {
        use PersonalFieldType as T;
        draft
            .field_rows()
            .filter(|row| !row.custom)
            .filter(|row| {
                let id = row.id.as_str();
                match self {
                    Self::Number => {
                        (id == self.id()
                            && matches!(row.field_type, T::CardNumber | T::Text | T::Concealed))
                            || (id.starts_with("field-") && row.field_type == T::CardNumber)
                    }
                    Self::Holder => {
                        row.field_type == T::Text
                            && (matches!(id, "cardholderName" | "fullName")
                                || imported_label(
                                    id,
                                    &row.label,
                                    &["cardholder", "cardholder name", "name on card"],
                                ))
                    }
                    Self::Expiry => {
                        matches!(row.field_type, T::MonthYear | T::Text)
                            && is_expiry(id, &row.label)
                    }
                    Self::Month | Self::Year => id == self.id() && row.field_type == T::Text,
                }
            })
            .min_by_key(|row| (row.removed, row.hidden, row.id != self.id()))
    }
}

fn imported_label(id: &str, label: &str, names: &[&str]) -> bool {
    id.starts_with("field-")
        && names
            .iter()
            .any(|name| label.trim().eq_ignore_ascii_case(name))
}

pub(super) fn is_expiry(id: &str, label: &str) -> bool {
    matches!(id, "expiry" | "expiryDate")
        || imported_label(
            id,
            label,
            &["expiry", "expiry date", "expiration", "expiration date"],
        )
}

pub(super) fn numeric_expiry(kind: PersonalSecretKind, field: &PersonalField) -> bool {
    kind == PersonalSecretKind::Card
        && field.field_type == PersonalFieldType::MonthYear
        && field.value.is_number()
        && is_expiry(&field.id, &field.label)
}

impl<V> Draft<V> {
    pub(super) fn expiry_pair(&self) -> Option<(usize, usize)> {
        if self.kind != PersonalSecretKind::Card {
            return None;
        }
        let month = Part::Month.row(self)?;
        let year = Part::Year.row(self)?;
        if month.hidden
            || year.hidden
            || month.removed != year.removed
            || month.concealed
            || year.concealed
        {
            return None;
        }
        Some((month.key, year.key))
    }

    pub(super) fn set_expiry_removed(&mut self, key: usize, removed: bool) -> bool {
        let Some((month, year)) = self.expiry_pair() else {
            return false;
        };
        if key != month && key != year {
            return false;
        }
        for key in [month, year] {
            if let Some(row) = self.row_mut(key) {
                row.removed = removed;
            }
        }
        true
    }

    pub(super) fn expiry_year(&self, key: usize) -> Option<usize> {
        self.expiry_pair()
            .filter(|(month, _)| *month == key)
            .map(|(_, year)| year)
    }
}

fn split_expiry<V>(draft: &Draft<V>) -> bool {
    let active = |row: &Row<V>| !row.hidden && !row.removed;
    let combined = Part::Expiry.row(draft);
    [Part::Month, Part::Year]
        .iter()
        .filter_map(|part| part.row(draft))
        .any(|row| combined.is_none() || (active(row) && !combined.is_some_and(active)))
}

fn month_year(text: &str) -> Option<(u32, u32)> {
    let text = text.trim();
    let (month, year) = text
        .split_once('/')
        .or_else(|| text.split_once('-').map(|(year, month)| (month, year)))
        .or_else(|| {
            (text.len() == 6 && text.bytes().all(|b| b.is_ascii_digit()))
                .then(|| (&text[4..], &text[..4]))
        })?;
    if !matches!(year.len(), 2 | 4) || month.len() > 2 {
        return None;
    }
    let full_year = year.len() == 4;
    let (month, year) = (month.parse::<u32>().ok()?, year.parse::<u32>().ok()?);
    (1..=12)
        .contains(&month)
        .then_some((month, if full_year { year } else { 2000 + year }))
}

pub(super) fn stored_month_year(
    source: &Value,
    entry: &str,
    salvage: bool,
) -> Result<Value, String> {
    let original = value_text(source);
    if entry == *original {
        return Ok(source.clone());
    }
    if entry.is_empty() {
        return Ok(Value::String(String::new()));
    }
    if let Some((month, year)) = month_year(entry) {
        if source.is_number() {
            return Ok(Value::from(year * 100 + month));
        }
        if original.contains('-') {
            return Ok(Value::String(format!("{year:04}-{month:02}")));
        }
        if original.len() == 6 && original.bytes().all(|b| b.is_ascii_digit()) {
            return Ok(Value::String(format!("{year:04}{month:02}")));
        }
    }
    if !source.is_number() {
        Ok(Value::String(entry.to_owned()))
    } else if salvage {
        Ok(source.clone())
    } else {
        Err("Enter the expiry as MM/YY or YYYYMM.".into())
    }
}

fn number_text(mut value: Zeroizing<String>, masked: bool) -> (&'static str, String) {
    let visa = value.trim().starts_with('4');
    let field = PersonalField::new(
        "number",
        "",
        PersonalFieldType::CardNumber,
        std::mem::take(&mut *value),
    );
    match card_number_text(&field, !masked) {
        Some(number) => (if visa { "VISA" } else { "CARD" }, number.to_string()),
        None => ("CARD", "•••• •••• •••• ••••".into()),
    }
}

impl DesktopView {
    pub(super) fn focus_card_part(
        &mut self,
        part: Part,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let Some(editor) = &mut self.item_editor else {
            return;
        };
        let key = if let Some(row) = part.row(&editor.draft) {
            let key = row.key;
            editor.draft.show(key);
            editor.draft.restore(key);
            key
        } else {
            let Some(key) = editor.draft.insert_template(part.id(), |seed| {
                make_inputs(seed, &HashSet::new(), window, cx)
            }) else {
                return;
            };
            self.watch_new_row(key, cx);
            key
        };
        if let Some(editor) = &mut self.item_editor
            && let Some(row) = editor.draft.row(key)
        {
            editor.scroll_to = None;
            editor.card_input = Some(key);
            row.inputs.value.update(cx, |input, cx| {
                input.focus(window, cx);
                input.select_all(cx);
            });
            cx.notify();
        }
    }

    fn card_value<V>(&self, row: &Row<V>, cx: &App) -> (Zeroizing<String>, bool) {
        if row.removed || row.hidden {
            return (Zeroizing::default(), true);
        }
        if let Some(input) = self
            .item_editor
            .as_ref()
            .and_then(|editor| editor.draft.row(row.key))
        {
            let input = input.inputs.value.read(cx);
            return (input.value(), input.is_masked());
        }
        let Some(item) = self.personal_detail.item() else {
            return (Zeroizing::default(), true);
        };
        let Some(field) = item
            .sections
            .iter()
            .flat_map(|section| &section.fields)
            .nth(row.key)
        else {
            return (Zeroizing::default(), true);
        };
        let masked = personal_detail::field_is_secret(item, field)
            && !self.personal_detail.revealed().contains(&row.key);
        (value_text(&field.value), masked)
    }

    fn card_part(&self, part: Part, text: String, cx: &mut Context<Self>) -> Div {
        let cell = div().min_w_0().h_8().rounded_md().map(|cell| match part {
            Part::Month | Part::Year => cell.max_w(rems(4.)),
            Part::Expiry => cell.max_w(rems(6.5)),
            _ => cell,
        });
        if let Some(editor) = &self.item_editor
            && let Some(row) = part.row(&editor.draft)
            && editor.card_input == Some(row.key)
        {
            return cell
                .bg(theming::input_background(cx))
                .border_1()
                .border_color(cx.theme().border)
                .map(|cell| match part {
                    Part::Expiry => cell.w(rems(6.5)),
                    Part::Month => cell.w(rems(3.)),
                    Part::Year => cell.w(rems(4.)),
                    _ => cell.w_full(),
                })
                .map(|cell| {
                    let (context, next) = match part {
                        Part::Month => (shortcuts::EXPIRY_MONTH, Part::Year),
                        Part::Year => (shortcuts::EXPIRY_YEAR, Part::Month),
                        _ => return cell,
                    };
                    cell.key_context(context).on_action(cx.listener(
                        move |view, _: &shortcuts::SwitchExpiryPart, window, cx| {
                            view.focus_card_part(next, window, cx);
                        },
                    ))
                })
                .child(row.inputs.value.clone());
        }
        cell.cursor_text()
            .hover(|cell| cell.bg(rgba(0xffff_ff1c)))
            .line_height(rems(2.))
            .truncate()
            .when(part == Part::Number && text.starts_with('•'), |cell| {
                cell.letter_spacing(crate::appearance::rem_size(cx) * 0.25)
            })
            .when(!matches!(part, Part::Month | Part::Year), |cell| {
                cell.px_3()
            })
            .on_mouse_down(
                gpui::MouseButton::Left,
                cx.listener(move |view, _, window, cx| {
                    window.prevent_default();
                    view.begin_edit(EditStart::Card(part), window, cx);
                }),
            )
            .child(text)
    }

    pub(in crate::app) fn render_payment_card<V>(
        &self,
        draft: &Draft<V>,
        cx: &mut Context<Self>,
    ) -> Div {
        let read = |part: Part| {
            part.row(draft)
                .map(|row| self.card_value(row, cx))
                .unwrap_or_default()
        };
        let (number, masked) = read(Part::Number);
        let (brand, number) = number_text(number, masked);
        let visible = |part, placeholder: &str| {
            let (value, masked) = read(part);
            if value.is_empty() {
                placeholder.to_owned()
            } else if masked {
                "••••".into()
            } else {
                value.to_string()
            }
        };
        let holder = visible(Part::Holder, "Cardholder");
        let expiry = if split_expiry(draft) {
            let month = visible(Part::Month, "MM");
            let year = visible(Part::Year, "YY");
            let month = format!("{:0>2}", month.trim());
            let year = short_year(&year);
            h_flex()
                .px_3()
                .child(self.card_part(Part::Month, month, cx))
                .child(
                    div()
                        .cursor_text()
                        .on_mouse_down(
                            gpui::MouseButton::Left,
                            cx.listener(|view, _, window, cx| {
                                window.prevent_default();
                                view.begin_edit(EditStart::Card(Part::Month), window, cx);
                            }),
                        )
                        .child("/"),
                )
                .child(self.card_part(Part::Year, year.into(), cx))
        } else {
            let date = visible(Part::Expiry, "MM/YY");
            let date = month_year(&date).map_or(date, |(month, year)| {
                format!("{month:02}/{:02}", year % 100)
            });
            self.card_part(Part::Expiry, date, cx)
        };
        v_flex()
            .relative()
            .w_full()
            .max_w(rems(340. / 16.))
            .max_h(rems(184. / 16.))
            .min_w_0()
            .aspect_ratio(340. / 184.)
            .min_h(rems(8.5))
            .flex_none()
            .rounded(rems(1.))
            .bg(rgb(0x0021_2121))
            .shadow(vec![
                gpui::BoxShadow::new(px(0.), px(5.), rgba(0x0000_0011)).blur_radius(px(16.)),
            ])
            .text_color(rgb(0x00ff_ffff))
            .text_body()
            .justify_between()
            .px(rems(10. / 16.))
            .py_4()
            .child(
                img(PATTERN.clone())
                    .absolute()
                    .inset_0()
                    .size_full()
                    .object_fit(ObjectFit::Fill),
            )
            .child(
                div()
                    .px_3()
                    .h_8()
                    .text_title()
                    .font_weight(gpui::FontWeight::EXTRA_BOLD)
                    .italic()
                    .child(brand),
            )
            .child(
                div()
                    .font_family(cx.theme().mono_font_family.clone())
                    .letter_spacing(px(1.))
                    .child(self.card_part(Part::Number, number, cx)),
            )
            .child(
                h_flex()
                    .justify_between()
                    .child(self.card_part(Part::Holder, holder, cx))
                    .child(expiry.flex_none()),
            )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use PersonalFieldType as T;

    fn draft(item: &PersonalSecret) -> Draft<String> {
        Draft::from_item(item, |seed| seed.value.to_owned())
    }

    fn save(item: &PersonalSecret, draft: &Draft<String>) -> PersonalSecret {
        draft
            .build(Some(item), &item.title, |value| {
                Some(RowValue {
                    value: Zeroizing::new(value.clone()),
                    label: None,
                })
            })
            .unwrap()
    }

    #[test]
    fn number_requires_reveal_and_a_valid_ending() {
        let number = || Zeroizing::new("4111-1111 1111 4242".to_owned());
        assert_eq!(
            number_text(number(), true),
            ("VISA", "•••• •••• •••• 4242".into())
        );
        assert_eq!(number_text(number(), false).1, "4111 1111 1111 4242");
        for value in ["", "4242", "4111xxxx1234"] {
            assert_eq!(
                number_text(Zeroizing::new(value.into()), true).1,
                "•••• •••• •••• ••••"
            );
        }
    }

    #[test]
    fn the_expiry_moves_and_restores_as_one_row_without_changing_storage() {
        let mut item = PersonalSecret::template(PersonalSecretKind::Card, "Card".into());
        let fields = &mut item.sections[0].fields;
        fields[2].value = "08".into();
        fields[3].value = "2029".into();
        fields[4].value = "123".into();
        let mut draft = draft(&item);
        assert_eq!(draft.expiry_pair(), Some((2, 3)));
        assert_eq!(draft.section_keys(2), [2, 4]);
        assert!(draft.move_row(2, 4));
        assert_eq!(draft.section_keys(2), [4, 2]);
        assert!(draft.move_row(2, 4));
        draft.remove(2, false);
        assert!(draft.row(3).unwrap().removed);
        draft.restore(2);
        assert_eq!(save(&item, &draft), item);
        draft.row_mut(3).unwrap().hidden = true;
        assert_eq!(draft.expiry_pair(), None);
    }

    #[test]
    fn partial_legacy_card_keeps_its_split_expiry_and_security_code() {
        let mut item = PersonalSecret::template(PersonalSecretKind::Card, "Everyday Visa".into());
        let fields = &mut item.sections[0].fields;
        fields[2].value = "08".into();
        fields.remove(3);
        fields[3].value = "123".into();
        let mut draft = draft(&item);
        assert!(split_expiry(&draft));
        assert!(Part::Year.row(&draft).is_none());
        draft
            .insert_template(Part::Year.id(), |seed| seed.value.to_owned())
            .unwrap();
        for (part, value) in [
            (Part::Holder, "John Doe"),
            (Part::Number, "4111111111111111"),
            (Part::Year, "2029"),
        ] {
            let key = part.row(&draft).unwrap().key;
            draft.show(key);
            draft.row_mut(key).unwrap().inputs = value.into();
        }
        let saved = save(&item, &draft);
        let fields = &saved.sections[0].fields;
        assert_eq!(
            fields.iter().map(|f| f.text().unwrap()).collect::<Vec<_>>(),
            ["John Doe", "4111111111111111", "08", "2029", "123"]
        );
        assert_eq!(fields[3].id, "expYear");
        assert!(fields[1].is_concealed());
        assert_eq!(item.sections[0].fields[0].text(), Some(""));
    }

    #[test]
    fn imported_expiry_edits_preserve_the_source_format_and_other_fields() {
        for (id, original, expected) in [
            ("expiry", Value::from("08/29"), Value::from("09/30")),
            ("expiryDate", Value::from("2029-08"), Value::from("2030-09")),
            ("field-3", Value::from(202_908), Value::from(203_009)),
        ] {
            let mut item = PersonalSecret::new(PersonalSecretKind::Card, "Imported".into());
            item.sections.push(PersonalSection {
                id: "section-0".into(),
                label: String::new(),
                fields: vec![
                    PersonalField::new("validFrom", "Valid from", T::MonthYear, 202_201),
                    PersonalField::new("pin", "PIN", T::Concealed, "1234"),
                    PersonalField::new("verificationNumber", "Code", T::Concealed, "123"),
                    PersonalField::new(id, "Expiration date", T::MonthYear, original),
                ],
            });
            let mut draft = draft(&item);
            assert_eq!(save(&item, &draft), item);
            assert!(!split_expiry(&draft));
            assert!(Part::Number.row(&draft).is_none());
            assert!(Part::Holder.row(&draft).is_none());
            let row = Part::Expiry.row(&draft).unwrap();
            assert_eq!(month_year(&row.inputs), Some((8, 2029)));
            let key = row.key;
            draft.row_mut(key).unwrap().inputs = "09/30".into();
            let saved = save(&item, &draft);
            item.sections[0].fields[3].value = expected;
            assert_eq!(saved, item);
        }
    }

    #[test]
    fn invalid_numeric_expiry_keeps_the_original_during_recovery() {
        let source = Value::from(202_908);
        assert!(stored_month_year(&source, "13/29", false).is_err());
        assert_eq!(stored_month_year(&source, "13/29", true).unwrap(), source);
        assert_eq!(stored_month_year(&source, "", false).unwrap(), "");
    }

    #[test]
    fn imported_fields_keep_their_own_keys_after_reordering() {
        let mut item = PersonalSecret::new(PersonalSecretKind::Card, "Card".into());
        item.sections.push(PersonalSection {
            id: "section-0".into(),
            label: String::new(),
            fields: vec![
                PersonalField::new("field-0", "Cardholder name", T::Text, "John Doe"),
                PersonalField::new("field-1", "Number", T::CardNumber, "4111111111111111"),
            ],
        });
        let mut draft = draft(&item);
        assert!(draft.move_row(1, 0));
        assert_eq!(Part::Holder.row(&draft).unwrap().key, 0);
        assert_eq!(Part::Number.row(&draft).unwrap().key, 1);
    }
}
