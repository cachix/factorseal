//! One card face for the redacted detail view and the live editor.
use super::*;
use std::sync::{Arc, LazyLock};

static CARD: LazyLock<Arc<gpui::Image>> = LazyLock::new(|| {
    Arc::new(gpui::Image::from_bytes(
        gpui::ImageFormat::Svg,
        include_bytes!("../../../../../platform/gpui/card.svg").to_vec(),
    ))
});

fn card_number(value: &str, revealed: bool, ending: Option<&str>) -> String {
    let valid = value
        .bytes()
        .all(|b| b.is_ascii_digit() || matches!(b, b' ' | b'-'));
    let digits = || value.chars().filter(char::is_ascii_digit);
    let count = digits().count();
    if revealed && !value.is_empty() {
        if !valid || count > 19 {
            return value.to_owned();
        }
        let mut grouped = String::new();
        for (i, c) in digits().enumerate() {
            if i != 0 && i % 4 == 0 {
                grouped.push(' ');
            }
            grouped.push(c);
        }
        return grouped;
    }
    // Never display a short, incomplete number as the last four digits.
    let tail = if valid && count >= 12 {
        digits().skip(count - 4).collect()
    } else {
        ending.unwrap_or("••••").to_owned()
    };
    format!("•••• •••• •••• {tail}")
}

fn preview_expiry(page: &ItemPage, value: Option<String>) -> String {
    let Some(value) = value else {
        return "MM/YY".into();
    };
    if page.editing && page.item.version.is_none() {
        creation::compact_expiry(&value).unwrap_or(value)
    } else {
        value
    }
}

impl Mobile {
    fn copy_card_number(&mut self, row: Row, cx: &mut Context<Self>) {
        let Page::Item(page) = &self.page else { return };
        if page.editing {
            if let Some(input) = self.inputs.get(&row.key("value")) {
                let draft = input.read(cx).value();
                if !draft.trim().is_empty() {
                    self.copy_field(row, &draft);
                }
            }
        } else if page.item.sections[row.0].fields[row.1].filled {
            self.use_field(row, true, cx);
        }
    }

    // The eye is inset from the right edge. Reserve the inset, half of
    // its 18 px glyph and another 27 px to the left of its center.
    fn card_holds(row: Row, padding: gpui::Pixels, shown: bool, cx: &Context<Self>) -> Div {
        let eye_space = padding + px(9. + 27.);
        div()
            .absolute()
            .inset_0()
            .child(
                div()
                    .absolute()
                    .inset_0()
                    .right(eye_space)
                    .child(Self::hold_action(
                        false,
                        move |this, cx| this.copy_card_number(row, cx),
                        cx,
                    )),
            )
            .when(!shown, |d| {
                d.child(
                    div()
                        .absolute()
                        .top_0()
                        .right_0()
                        .bottom_0()
                        .w(eye_space)
                        .child(Self::tap_only(cx)),
                )
            })
    }

    fn card_number_line(
        &self,
        page: &ItemPage,
        field: Option<(Row, &Section, &Field)>,
        small: bool,
        cx: &mut Context<Self>,
    ) -> Div {
        let edge = px(if small { 16. } else { 20. });
        // The copy button beside a saved number has room of its own.
        let copy = field
            .filter(|(_, _, field)| !page.editing && field.filled)
            .map(|(row, _, _)| self.card_copy(page, row, cx));
        let padding = if copy.is_some() { px(8.) } else { edge };
        let mut line = div()
            .flex()
            .items_center()
            .flex_1()
            .min_w_0()
            .h(px(56.))
            .gap_2()
            .pl(edge)
            .pr(padding)
            .font_family("IBM Plex Mono");
        let mut number = card_number("", false, None);
        let mut toggle = None;
        if let Some((row, _, field)) = field {
            let shown = page.revealed(row);
            if page.editing {
                let draft = self
                    .inputs
                    .get(&row.key("value"))
                    .map_or_else(|| text(field), |i| i.read(cx).value());
                number = card_number(&draft, shown.is_some(), None);
                toggle = Some((row, shown.is_some(), draft.is_empty()));
            } else if field.filled {
                number = card_number(
                    shown.map_or("", |s| s.as_str()),
                    shown.is_some(),
                    field.ending.as_deref(),
                );
                toggle = Some((row, shown.is_some(), false));
            }
        }

        let size = match (small, number.len() > 19 && number.is_ascii()) {
            (true, true) => 14.,
            (true, false) | (false, true) => 16.,
            _ => 18.,
        };
        line = line
            .text_size(px(size))
            .child(div().min_w_0().flex_1().truncate().child(number));
        let line = if let Some((row, shown, empty)) = toggle {
            line.id("card-number")
                .when(self.preferences.reduced_motion || cx.reduce_motion(), |d| {
                    d.active(|s| s.opacity(0.7))
                })
                .role(Role::Button)
                .aria_label(if empty {
                    "Enter card number"
                } else if shown {
                    "Hide card number"
                } else {
                    "Show card number"
                })
                .relative()
                // Keep the feedback inside the card, with room around both the
                // first digit and the eye. The entire band accepts taps.
                .child(
                    div()
                        .absolute()
                        .top(px(4.))
                        .bottom(px(4.))
                        .left(px(6.))
                        .right(px(6.))
                        .child(self.contact(cx)),
                )
                .child(
                    svg()
                        .data(if empty {
                            controls::PENCIL
                        } else if shown {
                            controls::HIDE
                        } else {
                            controls::EYE
                        })
                        .size(px(18.))
                        .flex_none()
                        .text_color(gpui::white()),
                )
                .when(!empty, |d| {
                    d.child(Self::card_holds(row, padding, shown, cx))
                })
                .on_click(cx.listener(move |this, _, _, cx| {
                    cx.stop_propagation();
                    if !this.busy && this.epoch == EPOCH.load(Ordering::Acquire) {
                        this.toggle_number(row, cx);
                    }
                }))
                .into_any_element()
        } else {
            line.into_any_element()
        };
        div()
            .flex()
            .flex_none()
            .items_center()
            .w_full()
            .child(line)
            .children(copy.map(|copy| copy.mr(edge - px(13.))))
    }

    fn card_copy(&self, page: &ItemPage, row: Row, cx: &mut Context<Self>) -> Stateful<Div> {
        let copied = page.copied.is_some_and(|(r, _)| r == row);
        self.button_surface(
            "copy-card-number",
            "Copy card number",
            gpui::Corners::all(0.75),
            move |this, _, cx| this.copy_card_number(row, cx),
            cx,
        )
        .bg(gpui::transparent_black())
        .min_w(px(44.))
        .child(
            svg()
                .data(if copied {
                    controls::CHECK
                } else {
                    controls::COPY
                })
                .size(px(18.))
                .text_color(gpui::white()),
        )
    }

    fn card_edge(small: bool) -> Div {
        div()
            .flex()
            .flex_1()
            .items_center()
            .px(px(if small { 16. } else { 20. }))
    }

    pub(super) fn card_preview(
        &self,
        page: &ItemPage,
        window: &Window,
        cx: &mut Context<Self>,
    ) -> Stateful<Div> {
        let find = |id: &str| {
            template_field(&page.item, id).filter(|(row, _, field)| {
                field.kind != FieldType::Totp
                    && !page.removed.contains(row)
                    && !page.hidden.contains(row)
            })
        };
        let read = |row: Row, field: &Field| {
            if page.editing
                && let Some(input) = self.inputs.get(&row.key("value"))
            {
                input.read(cx).value()
            } else {
                text(field)
            }
        };
        let value = |id: &str| {
            let (row, _, field) = find(id)?;
            if field.concealed {
                return None;
            }
            let v = read(row, field);
            (!v.trim().is_empty()).then(|| v.trim().to_owned())
        };
        let holder = value("cardholderName")
            .or_else(|| value("fullName"))
            .unwrap_or_else(|| "Cardholder".into());
        let expires = match (value("expMonth"), value("expYear")) {
            (Some(m), Some(y)) => short_expiry(&m, &y),
            _ => preview_expiry(page, value("expiry")),
        };
        let small = window.viewport_size().width < px(360.);
        let number = find("number");
        let line = self.card_number_line(page, number, small, cx);
        let name = if page.editing {
            self.value("item-title", cx)
        } else {
            page.item.title.clone()
        };
        div()
            .id("card-preview")
            .flex()
            .flex_col()
            .relative()
            .w_full()
            .max_w(px(420.))
            .mx_auto()
            .aspect_ratio(340. / 184.)
            .min_h(px(152.))
            .flex_none()
            .rounded_2xl()
            .bg(rgb(0x0021_2121))
            .text_color(gpui::white())
            .child(
                gpui::img(CARD.clone())
                    .absolute()
                    .inset_0()
                    .size_full()
                    .object_fit(gpui::ObjectFit::Fill),
            )
            .child(
                Self::card_edge(small).child(
                    div()
                        .mr(px(36.))
                        .text_lg()
                        .font_weight(FontWeight::SEMIBOLD)
                        .truncate()
                        .child(if name.trim().is_empty() {
                            "Payment card".into()
                        } else {
                            name
                        }),
                ),
            )
            .child(line)
            .child(
                Self::card_edge(small)
                    .justify_between()
                    .gap_2()
                    .child(div().flex_1().min_w_0().truncate().child(holder))
                    .child(div().max_w(px(86.)).truncate().child(expires)),
            )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn live_number_masks_short_and_invalid_input_and_never_reuses_saved_suffix() {
        for value in ["", "1234", "4111-1111", "4111 1111 1111 222x"] {
            assert_eq!(card_number(value, false, None), "•••• •••• •••• ••••");
        }
        assert_eq!(
            card_number("4111-1111 1111 2222", false, None),
            "•••• •••• •••• 2222"
        );
        assert_eq!(card_number("", false, Some("1234")), "•••• •••• •••• 1234");
        assert_eq!(
            card_number("4111111111112222", true, None),
            "4111 1111 1111 2222"
        );
    }
}
