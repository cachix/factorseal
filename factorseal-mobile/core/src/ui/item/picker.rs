//! A website belongs to the account. Custom URLs have editable labels.
use super::*;

const CUSTOM: [FieldType; 9] = [
    FieldType::Text,
    FieldType::Concealed,
    FieldType::Multiline,
    FieldType::Url,
    FieldType::Email,
    FieldType::Phone,
    FieldType::Date,
    FieldType::MonthYear,
    FieldType::Totp,
];

pub(super) fn type_name(kind: &FieldType) -> &'static str {
    match kind {
        FieldType::Text => "Text",
        FieldType::Concealed => "Hidden text",
        FieldType::Multiline => "Multiline text",
        FieldType::Url => "URL",
        FieldType::Email => "Email",
        FieldType::Phone => "Phone number",
        FieldType::Date => "Date",
        FieldType::MonthYear => "Month and year",
        FieldType::Totp => "One-time password",
        _ => "Custom field",
    }
}
pub(super) fn icon(kind: &FieldType) -> &'static [u8] {
    match kind {
        FieldType::Concealed | FieldType::CardNumber | FieldType::SshKey => controls::LOCK,
        FieldType::Url => controls::LINK,
        FieldType::Email => controls::MAIL,
        FieldType::Phone => controls::PHONE,
        FieldType::Date | FieldType::MonthYear => controls::DATE,
        FieldType::Totp => controls::CLOCK,
        FieldType::Multiline | FieldType::Address => controls::LINES,
        _ => controls::TEXT,
    }
}

pub(super) fn can_change(field: &Field) -> bool {
    CUSTOM.contains(&field.kind)
        && matches!(field.value, None | Some(Value::String(_) | Value::Null))
}

pub(in crate::ui) struct FieldPicker {
    pub(in crate::ui) from_detail: bool,
    custom: bool,
}

#[cfg(test)]
impl FieldPicker {
    pub(super) fn custom() -> Self {
        Self {
            from_detail: false,
            custom: true,
        }
    }
}

enum Choice {
    Existing(Row),
    Template(usize),
    Website,
    Custom(FieldType),
}

impl ItemPage {
    fn change_type(&mut self, row: Row, kind: &FieldType, filled: bool) -> bool {
        let Some(item) = Rc::get_mut(&mut self.item) else {
            return false;
        };
        let field = &mut item.sections[row.0].fields[row.1];
        if !can_change(field) {
            return false;
        }
        let concealed = matches!(kind, FieldType::Concealed | FieldType::Totp);
        if field.concealed && filled && !concealed && self.make_visible.as_ref() != Some(kind) {
            self.make_visible = Some(kind.clone());
            return false;
        }
        let original = self
            .original
            .entry(row)
            .or_insert_with(|| (field.kind.clone(), field.concealed));
        if &original.0 == kind && original.1 == concealed {
            self.original.remove(&row);
        }
        field.kind = kind.clone();
        field.concealed = concealed;
        self.shown = None;
        self.focus = Some(row.key("value"));
        self.picker = None;
        self.make_visible = None;
        self.changing = None;
        true
    }

    fn choose(&mut self, choice: &Choice) {
        match choice {
            Choice::Existing(row) => {
                self.removed.remove(row);
                if self.hidden.remove(row) {
                    self.added.insert(*row);
                }
                self.focus = Some(row.key("value"));
            }
            Choice::Template(index) => {
                if let Some((section, label, field)) =
                    missing_fields(&self.item).into_iter().nth(*index)
                {
                    self.append(&section, &label, field);
                }
            }
            Choice::Website => self.add(FieldType::Url, true),
            Choice::Custom(kind) => self.add(kind.clone(), false),
        }
        self.picker = None;
    }
}

impl Mobile {
    pub(super) fn pick_field(
        &mut self,
        from_detail: bool,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if let Page::Item(page) = &mut self.page
            && page.editing
        {
            window.blur(cx);
            page.changing = None;
            page.make_visible = None;
            page.generate = None;
            page.shown = None;
            page.picker = Some(FieldPicker {
                from_detail,
                custom: false,
            });
            cx.notify();
        }
    }

    pub(super) fn type_button(
        &self,
        row: Row,
        label: &str,
        cx: &mut Context<Self>,
    ) -> Stateful<Div> {
        self.quiet(
            row.key("type"),
            label.to_owned(),
            move |this, window, cx| {
                this.pick_field(false, window, cx);
                if let Page::Item(page) = &mut this.page {
                    page.changing = Some(row);
                }
            },
            cx,
        )
        .flex_1()
        .min_w_0()
        .px_0()
        .justify_start()
        .gap_1()
        .text_sm()
        .aria_label(format!("Change type, {label}"))
        .child(
            svg()
                .data(controls::DOWN)
                .size(px(16.))
                .text_color(self.colors.muted),
        )
    }

    fn choose_field(&mut self, choice: &Choice, cx: &mut Context<Self>) {
        let Page::Item(page) = &mut self.page else {
            return;
        };
        if page.picker.is_none() {
            return;
        }
        if let (Some(row), Choice::Custom(kind)) = (page.changing, choice) {
            let Some(input) = self.inputs.get(&row.key("value")) else {
                return;
            };
            let value = input.read(cx).value();
            if page.change_type(row, kind, !value.is_empty()) {
                let field = &page.item.sections[row.0].fields[row.1];
                input.update(cx, |input, cx| {
                    input.set_masked(field.concealed, cx);
                    input.configure_lines(
                        *kind == FieldType::Multiline || value.contains(['\r', '\n']),
                        placeholder(field),
                        cx,
                    );
                });
            }
        } else if let Choice::Custom(kind) = choice
            && *kind != FieldType::Totp
        {
            page.pending_field = Some(kind.clone());
        } else {
            page.choose(choice);
        }
    }

    fn insert_pending(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Page::Item(page) = &mut self.page else {
            return;
        };
        let Some(value) = self.inputs.get("pending-value") else {
            return;
        };
        if value.read(cx).value().is_empty() {
            value.update(cx, |input, cx| input.focus(window, cx));
            return;
        }
        let Some(kind) = page.pending_field.take() else {
            return;
        };
        window.blur(cx);
        page.add(kind, false);
        if let Some(focus) = page.focus.take() {
            let value_key = focus.replacen("label-", "value-", 1);
            if let Some(label) = self.inputs.remove("pending-label") {
                self.inputs.insert(focus, label);
            }
            if let Some(input) = self.inputs.remove("pending-value") {
                self.inputs.insert(value_key, input);
            }
            self.scroll.scroll_to_bottom();
        }
        cx.notify();
    }

    // All dismissal paths (including the sheet grip) must go through here.
    pub(in crate::ui) fn intercept_field_close(&mut self, cx: &mut Context<Self>) -> bool {
        let Page::Item(page) = &mut self.page else {
            return false;
        };
        if page.make_visible.take().is_some() {
            cx.notify();
            return true;
        }
        if page.pending_field.is_none() {
            return false;
        }
        if self.menu == Some(Menu::DiscardField) {
            self.menu = None;
        } else if ["pending-label", "pending-value"].iter().any(|key| {
            self.inputs
                .get(*key)
                .is_some_and(|field| !field.read(cx).value().is_empty())
        }) {
            self.menu = Some(Menu::DiscardField);
        } else {
            page.pending_field = None;
            self.inputs.remove("pending-label");
            self.inputs.remove("pending-value");
        }
        cx.notify();
        true
    }

    pub(in crate::ui) fn new_field_sheet(
        &mut self,
        kind: &FieldType,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Stateful<Div> {
        if self.menu == Some(Menu::DiscardField) {
            return self.discard_sheet(
                "Discard this field?",
                "Discard field",
                "Keep editing",
                Self::finish_dismiss,
                cx,
            );
        }
        let focus = !self.inputs.contains_key("pending-label");
        let name = self.input(
            "pending-label",
            "",
            "Field name (optional)",
            false,
            window,
            cx,
        );
        let secret = matches!(kind, FieldType::Concealed);
        let value = if *kind == FieldType::Multiline {
            self.input_multiline("pending-value", "", "Value", false, window, cx)
        } else {
            self.input("pending-value", "", "Value", secret, window, cx)
        };
        if focus && let Some(input) = self.inputs.get("pending-label") {
            input.update(cx, |input, cx| input.focus(window, cx));
        }
        let header = div()
            .flex()
            .items_center()
            .gap_2()
            .child(
                svg()
                    .data(icon(kind))
                    .size(px(20.))
                    .text_color(self.colors.fg),
            )
            .child(
                div()
                    .flex_1()
                    .text_xl()
                    .font_weight(FontWeight::SEMIBOLD)
                    .say(type_name(kind)),
            )
            .child(self.icon_button(
                "cancel-field",
                "Cancel",
                controls::CLOSE,
                |this, window, cx| {
                    window.blur(cx);
                    this.dismiss_sheet(cx);
                },
                cx,
            ));
        let sheet = div()
            .id("pending-field")
            .occlude()
            .flex()
            .flex_col()
            .max_h(self.available_height(window))
            .w_full()
            .rounded_t_2xl()
            .bg(self.colors.bg)
            .px_4()
            .pb_4()
            .gap_2()
            .child(self.grip(cx))
            .child(
                div()
                    .id("field-inputs")
                    .flex()
                    .flex_col()
                    .gap_3()
                    .overflow_y_scroll()
                    .restrict_scroll_to_axis()
                    .min_h_0()
                    .child(header)
                    .child(name)
                    .child(value),
            )
            .child(
                self.primary_when(
                    self.inputs
                        .get("pending-value")
                        .is_some_and(|value| !value.read(cx).value().is_empty()),
                    "insert-field",
                    "Add field",
                    Self::insert_pending,
                    cx,
                ),
            );
        self.sheet(sheet, cx)
    }

    fn field_option(
        &self,
        id: impl Into<ElementId>,
        label: &str,
        glyph: &'static [u8],
        choice: Choice,
        cx: &mut Context<Self>,
    ) -> Stateful<Div> {
        self.quiet(
            id,
            label.to_owned(),
            move |this, _, cx| this.choose_field(&choice, cx),
            cx,
        )
        .flex_row_reverse()
        .justify_start()
        .gap_3()
        .child(
            svg()
                .data(glyph)
                .size(px(20.))
                .flex_none()
                .text_color(self.colors.muted),
        )
    }

    fn change_options(
        &self,
        list: Stateful<Div>,
        page: &ItemPage,
        row: Row,
        cx: &mut Context<Self>,
    ) -> Stateful<Div> {
        let selected = &page.item.sections[row.0].fields[row.1].kind;
        if let Some(kind) = page.make_visible.clone() {
            return list
                .gap_2()
                .p_3()
                .say("Anyone viewing this item will see the value without tapping Reveal.")
                .child(self.primary(
                    "confirm-visible",
                    "Make value visible",
                    move |this, _, cx| this.choose_field(&Choice::Custom(kind.clone()), cx),
                    cx,
                ))
                .child(self.button(
                    "keep-hidden",
                    "Keep hidden",
                    |this, _, cx| this.finish_dismiss(cx),
                    cx,
                ));
        }
        list.child(self.custom_types(Some(selected), cx))
    }

    fn field_list(&self, page: &ItemPage, cx: &mut Context<Self>) -> Div {
        let group = |label: &'static str| {
            div()
                .text_sm()
                .font_weight(FontWeight::SEMIBOLD)
                .text_color(self.colors.muted)
                .pl_3()
                .pt_3()
                .pb_1()
                .say(label)
        };
        let mut list = div()
            .id(if page.changing.is_some() {
                "types"
            } else {
                "field-list"
            })
            .overflow_y_scroll()
            .restrict_scroll_to_axis()
            .min_h_0()
            .flex()
            .flex_col()
            .pb_3();
        let mut body = div().flex().flex_col().min_h_0();
        if let Some(row) = page.changing {
            return body.child(self.change_options(list, page, row, cx));
        }
        let missing = missing_fields(&page.item);
        let count = missing.len()
            + page.removed.union(&page.hidden).count()
            + usize::from(page.item.kind == Kind::Login);
        // Keep short lists in one view. A card or identity can have dozens
        // of optional fields; custom types need to stay one tap away.
        let split = count > 4;
        if split {
            let custom = page.picker.as_ref().is_some_and(|p| p.custom);
            // Do not move the selector when its shorter panel is selected.
            body = body
                .h(px(448.))
                .child(div().flex_none().px_2().py_2().child(self.segments(
                    "field-section",
                    ["For this item", "Custom fields"],
                    usize::from(custom),
                    |this, index, _, _| {
                        if let Page::Item(page) = &mut this.page
                            && let Some(picker) = &mut page.picker
                        {
                            picker.custom = index == 1;
                        }
                    },
                    cx,
                )));
            if custom {
                return body.child(
                    div()
                        .id("custom-fields")
                        .overflow_y_scroll()
                        .restrict_scroll_to_axis()
                        .min_h_0()
                        .pb_3()
                        .child(self.custom_types(None, cx)),
                );
            }
        }
        list = self.template_fields(list, page, missing, cx);
        if !split {
            if count > 0 {
                list = list.child(group("Custom fields"));
            }
            list = list.child(self.custom_types(None, cx));
        }
        body.child(list)
    }

    fn template_fields(
        &self,
        mut list: Stateful<Div>,
        page: &ItemPage,
        missing: Vec<(String, String, Field)>,
        cx: &mut Context<Self>,
    ) -> Stateful<Div> {
        for (row, _, field) in rows(&page.item) {
            if !page.removed.contains(&row) && !page.hidden.contains(&row) {
                continue;
            }
            let label = if field.label.is_empty() {
                type_name(&field.kind)
            } else {
                &field.label
            };
            let (text, glyph) = if page.removed.contains(&row) {
                (format!("Restore {label}"), controls::UNDO)
            } else {
                (label.to_string(), icon(&field.kind))
            };
            list = list.child(self.field_option(
                row.key("restore"),
                &text,
                glyph,
                Choice::Existing(row),
                cx,
            ));
        }
        for (i, (_, _, field)) in missing.into_iter().enumerate() {
            list = list.child(self.field_option(
                ("template", i),
                &field.label,
                icon(&field.kind),
                Choice::Template(i),
                cx,
            ));
        }
        if page.item.kind == Kind::Login {
            list = list.child(self.field_option(
                "another-website",
                "Additional website",
                controls::LINK,
                Choice::Website,
                cx,
            ));
            list = list.child(
                div()
                    .px_3()
                    .pb_1()
                    .text_sm()
                    .text_color(self.colors.muted)
                    .say("Autofill checks websites and custom URLs."),
            );
        }

        list
    }

    fn custom_types(&self, selected: Option<&FieldType>, cx: &mut Context<Self>) -> Div {
        let mut types = div().flex().flex_col().flex_none().px_2().pt_2().gap_2();
        for pair in CUSTOM.chunks(2) {
            let mut row = div().flex().flex_none().items_stretch().gap_2();
            for kind in pair {
                let choice = Choice::Custom(kind.clone());
                row = row.child(self.choice_tile(
                    type_name(kind),
                    icon(kind),
                    selected.map(|s| s == kind),
                    move |this, _, cx| this.choose_field(&choice, cx),
                    cx,
                ));
            }
            types = types.child(row);
        }
        types
    }

    pub(in crate::ui) fn field_picker(
        &self,
        page: &ItemPage,
        cx: &mut Context<Self>,
    ) -> Stateful<Div> {
        let list = self.field_list(page, cx);
        let header = div()
            .flex()
            .flex_none()
            .items_center()
            .justify_between()
            .border_b_1()
            .border_color(self.colors.line)
            .pl_3()
            .py_1()
            .child(div().text_xl().font_weight(FontWeight::SEMIBOLD).say(
                if page.make_visible.is_some() {
                    "Show this value?"
                } else if page.changing.is_some() {
                    "Field type"
                } else {
                    "Add field"
                },
            ))
            .when(page.make_visible.is_none(), |d| {
                d.child(self.icon_button(
                    "close-fields",
                    "Close field picker",
                    controls::CLOSE,
                    |this, _, cx| this.dismiss_sheet(cx),
                    cx,
                ))
            });
        let sheet = div()
            .id("field-picker")
            .occlude()
            .flex()
            .flex_col()
            .max_h(gpui::relative(0.94))
            .w_full()
            .rounded_t_2xl()
            .bg(self.colors.bg)
            .child(self.grip(cx))
            .px_2()
            .child(header)
            .child(list);
        self.sheet(sheet, cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use factorseal::personal::{PersonalSecretKind, templates};

    fn login() -> ItemPage {
        let item = templates::new_item(PersonalSecretKind::Login);
        ItemPage::new(crate::items::draft(&item, None), true)
    }

    #[test]
    fn custom_fields_survive_save_reopen_and_redaction() {
        let mut page = login();
        for kind in CUSTOM {
            page.choose(&Choice::Custom(kind));
        }
        let mut inputs = HashMap::from([("item-title".to_string(), "Account".to_string())]);
        for (row, section, field) in rows(&page.item) {
            if !custom(section, field) {
                continue;
            }
            let value = match field.kind {
                FieldType::Totp => "JBSWY3DPEHPK3PXP",
                FieldType::MonthYear => "08/29",
                FieldType::Multiline => "a\nb",
                FieldType::Url => "https://example.invalid",
                _ => "sample",
            };
            inputs.insert(row.key("label"), format!("Field {}", row.1));
            inputs.insert(row.key("value"), value.into());
        }
        let draft = page
            .draft(|k| inputs.get(k).cloned().unwrap_or_default())
            .unwrap();
        let stored = crate::items::apply(&draft, None).unwrap();
        let view = crate::items::view(&stored, None, false);
        let edit = crate::items::draft(&stored, None);
        let custom_rows: Vec<_> = rows(&edit).filter(|(_, s, _)| s.id == "custom").collect();
        assert_eq!(custom_rows.len(), CUSTOM.len());
        for ((row, _, field), kind) in custom_rows.into_iter().zip(CUSTOM) {
            assert_eq!(field.kind, kind);
            // Notes move out of sections when stored. Match by ID across saves.
            let original = rows(&page.item)
                .find(|(_, _, f)| f.id == field.id)
                .unwrap()
                .0;
            assert_eq!(field.label, inputs[&original.key("label")]);
            assert_eq!(*text(field), inputs[&original.key("value")]);
            if matches!(kind, FieldType::Totp | FieldType::Concealed) {
                assert!(view.sections[row.0].fields[row.1].value.is_none());
            }
        }
    }

    #[test]
    fn adding_a_code_reuses_the_empty_slot_and_validates_before_save() {
        let mut page = login();
        let row = Row(0, 3);
        assert!(page.hidden.contains(&row));
        page.choose(&Choice::Existing(row));
        assert!(!page.hidden.contains(&row));
        assert_eq!(page.focus.as_deref(), Some("value-0-3"));
        for bad in ["", "invalid!"] {
            let result = page.draft(|k| match k {
                "item-title" => "Login".into(),
                "value-0-3" => bad.into(),
                _ => String::new(),
            });
            assert_eq!(result.err().unwrap().0, row.key("value"));
        }
        page.removed.insert(row);
        page.choose(&Choice::Existing(row));
        assert!(!page.removed.contains(&row));
        assert_eq!(
            rows(&page.item)
                .filter(|(_, _, field)| field.kind == FieldType::Totp)
                .count(),
            1
        );
    }

    #[test]
    fn a_hidden_value_needs_explicit_confirmation_before_display() {
        let mut page = login();
        page.choose(&Choice::Custom(FieldType::Concealed));
        let row = rows(&page.item).last().unwrap().0;
        assert!(!page.change_type(row, &FieldType::Text, true));
        assert!(page.item.sections[row.0].fields[row.1].concealed);
        assert!(page.change_type(row, &FieldType::Text, true));
        assert!(!page.item.sections[row.0].fields[row.1].concealed);
        assert!(page.change_type(row, &FieldType::Concealed, true));
        assert!(page.original.is_empty());
    }

    #[test]
    fn website_and_named_url_use_distinct_slots() {
        let mut page = login();
        page.choose(&Choice::Website);
        page.choose(&Choice::Custom(FieldType::Url));
        let slots: Vec<_> = rows(&page.item)
            .filter(|(_, _, f)| f.kind == FieldType::Url)
            .map(|(_, s, f)| (s.id.as_str(), f.id.as_str()))
            .collect();
        assert_eq!(
            slots,
            [
                ("account", "url-0"),
                ("account", "url-1"),
                ("custom", "custom-0")
            ]
        );
    }
}
