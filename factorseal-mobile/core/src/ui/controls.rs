//! Compact glyphs with a full finger-sized target. Artwork never defines the hit area.
use super::*;
use gpui::Text;
use std::{cell::RefCell, collections::HashMap};
use unicode_segmentation::UnicodeSegmentation;

const SOFT_BREAK: char = '\u{200b}';

// GPUI wraps at word boundaries, but a host, token or username may have none.
// Give only the rendered label soft breaks. Never change the input, stored
// value, target of a link or text sent to the clipboard.
pub(super) fn breakable(value: &str) -> String {
    let mut output = String::with_capacity(value.len());
    let mut count = 0;
    for cluster in value.graphemes(true) {
        if cluster == ":" {
            // Keep an explicit port together.
            count = 0;
        }
        if count == 10 {
            output.push(SOFT_BREAK);
            count = 0;
        }
        output.push_str(cluster);
        count += 1;
        if matches!(cluster, "." | "/" | "@" | "_" | "-" | "?" | "&" | "=") {
            output.push(SOFT_BREAK);
            count = 0;
        } else if cluster.trim().is_empty() {
            count = 0;
        }
    }
    output
}

thread_local! {
    static SPOKEN: RefCell<HashMap<SharedString, u32>> = RefCell::default();
}

// Accessibility ids must be unique among siblings, but two rows may show the
// same text. Count repeats within a frame, so an unchanged text keeps its id.
pub(super) fn begin_frame() {
    SPOKEN.with_borrow_mut(HashMap::clear);
}

/// GPUI hides plain text from screen readers. Use this for text outside a
/// labelled control, and never for a secret that is not shown on screen.
fn spoken(text: SharedString) -> AnyElement {
    let repeat = SPOKEN.with_borrow_mut(|seen| {
        let count = seen.entry(text.clone()).or_default();
        *count += 1;
        *count
    });
    let id: ElementId = (ElementId::from(text.clone()), repeat.to_string()).into();
    if !text.contains(SOFT_BREAK) {
        return Text::new(id, text).into_any_element();
    }
    // A soft break inside a word would make a voice stop there.
    div()
        .id(id)
        .role(Role::Label)
        .aria_value(text.replace(SOFT_BREAK, ""))
        .child(text)
        .into_any_element()
}

pub(super) trait Say: ParentElement + Sized {
    fn say(self, text: impl Into<SharedString>) -> Self {
        self.child(spoken(text.into()))
    }
}
impl<E: ParentElement> Say for E {}

macro_rules! stroke {
    ($path:literal) => {
        concat!(
            r#"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24"><path fill="none" stroke="black" stroke-linejoin="round" stroke-linecap="round" stroke-width="1.8" d=""#,
            $path,
            r#""/></svg>"#
        ).as_bytes()
    };
}
pub(super) const USER: &[u8] =
    stroke!("M16 8a4 4 0 1 1-8 0a4 4 0 0 1 8 0M5 21v-2a4 4 0 0 1 4-4h6a4 4 0 0 1 4 4v2");
pub(super) const SETTINGS: &[u8] = stroke!(
    "M10 2h4l.65 2.6L17 6l2.6-.7 2 3.5-1.9 1.9v2.6l1.9 1.9-2 3.5L17 18l-2.35 1.4L14 22h-4l-.65-2.6L7 18l-2.6.7-2-3.5 1.9-1.9v-2.6L2.4 8.8l2-3.5L7 6l2.35-1.4ZM15.4 12a3.4 3.4 0 1 1-6.8 0a3.4 3.4 0 0 1 6.8 0"
);
pub(super) const TAB_ICONS: [&[u8]; 3] = [
    include_bytes!("../../../../assets/filled/user.svg"),
    include_bytes!("../../../../assets/filled/network.svg"),
    include_bytes!("../../../../assets/filled/settings.svg"),
];
pub(super) const LOCK: &[u8] =
    stroke!("M6 10h12q2 0 2 2v7q0 2-2 2H6q-2 0-2-2v-7q0-2 2-2M8 10V7a4 4 0 0 1 8 0v3M12 14v3");
pub(super) const PLUS: &[u8] = stroke!("M12 4v16M4 12h16");
pub(super) const CLOSE: &[u8] = stroke!("M6 6l12 12M18 6 6 18");
pub(super) const SEARCH: &[u8] =
    stroke!("M17 10.5a6.5 6.5 0 1 1-13 0 6.5 6.5 0 1 1 13 0M15 15l5.5 5.5");
pub(super) const BACK: &[u8] = stroke!("M10 5l-7 7 7 7M3 12h18");
pub(super) const COPY: &[u8] =
    stroke!("M8 6V4q0-2 2-2h9q2 0 2 2v9q0 2-2 2h-1M5 9h8q2 0 2 2v9q0 2-2 2H5q-2 0-2-2v-9q0-2 2-2Z");
pub(super) const EYE: &[u8] =
    stroke!("M2 12Q12 -3 22 12Q12 27 2 12ZM15 12a3 3 0 1 1-6 0 3 3 0 1 1 6 0");
pub(super) const HIDE: &[u8] =
    stroke!("M3 3l18 18M10 5q7-1 12 7l-3 4M6 7l-4 5q6 9 14 6M10 10a3 3 0 0 0 4 4");
pub(super) const STAR: &[u8] =
    stroke!("M12 2l3 6.3 7 .95-5.1 5 1.3 7-6.2-3.4-6.2 3.4 1.3-7-5.1-5 7-.95Z");
pub(super) const UNDO: &[u8] = stroke!("M9 4L3 10l6 6M3 10h12q6 0 6 5.5Q21 21 15 21h-3");
pub(super) const DEVICES: &[u8] =
    stroke!("M9 3h6v6H9zM3 15h6v6H3zM15 15h6v6h-6zM12 9v3M6 15v-3h12v3");
pub(super) const PALETTE: &[u8] =
    stroke!("M12 21a9 9 0 1 1 9-9c0 3-2 4-4 4h-3c-3 0 2 5-2 5ZM7 11h.1M10 7h.1M15 8h.1M17 12h.1");
pub(super) const DICE: &[u8] = stroke!(
    "M6 3h12q3 0 3 3v12q0 3-3 3H6q-3 0-3-3V6q0-3 3-3ZM7 7h.15M17 17h.15M12 12h.15M7 17h.15M17 7h.15"
);
pub(super) const TRANSFER: &[u8] = stroke!("M3 7h17l-4-4M21 17H4l4 4");
pub(super) const DRIVE: &[u8] =
    stroke!("M3 13l3-9h12l3 9M5 13h14q2 0 2 2v3q0 2-2 2H5q-2 0-2-2v-3q0-2 2-2ZM7 16h.2M11 16h.2");
pub(super) const KEY: &[u8] = stroke!("M14 13a5 5 0 1 0-3-3l-8 8v3h4v-3h3v-2zM16 7h.1");
pub(super) const TEXT: &[u8] = stroke!("M5 7V4h14v3M12 4v16M8 20h8");
pub(super) const LINK: &[u8] =
    stroke!("M9 15l6-6M8 10l-3 3a4.25 4.25 0 0 0 6 6l3-3M10 8l3-3a4.25 4.25 0 0 1 6 6l-3 3");
pub(super) const PHONE: &[u8] =
    stroke!("M4 3h4l2 5-3 2a16 16 0 0 0 7 7l2-3 5 2v4q0 2-3 1A20 20 0 0 1 3 6q-1-3 1-3Z");
pub(super) const MAIL: &[u8] =
    stroke!("M5 5h14q2 0 2 2v10q0 2-2 2H5q-2 0-2-2V7q0-2 2-2ZM4 7l8 6 8-6");
pub(super) const DATE: &[u8] =
    stroke!("M5 5h14q2 0 2 2v12q0 2-2 2H5q-2 0-2-2V7q0-2 2-2ZM4 10h16M7 3v4M17 3v4");
pub(super) const CLOCK: &[u8] = stroke!("M21 12a9 9 0 1 1-18 0 9 9 0 1 1 18 0M12 7v5l3 2");
pub(super) const LINES: &[u8] = stroke!("M4 5h16M4 10h16M4 15h16M4 20h9");
pub(super) const DOWN: &[u8] = stroke!("M6 9l6 6 6-6");
pub(super) const EXTERNAL: &[u8] =
    stroke!("M13 4h7v7M20 4L9 15M10 5H6q-2 0-2 2v11q0 2 2 2h11q2 0 2-2v-4");
pub(super) const CHECK: &[u8] = stroke!("M4 12l5 5L20 6");
pub(super) const MORE: &[u8] = br#"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24"><circle cx="5" cy="12" r="1.75"/><circle cx="12" cy="12" r="1.75"/><circle cx="19" cy="12" r="1.75"/></svg>"#;
pub(super) const GLOBE: &[u8] =
    stroke!("M21 12a9 9 0 1 1-18 0 9 9 0 1 1 18 0M3 12h18M12 3c-5 5-5 13 0 18 5-5 5-13 0-18Z");
pub(super) const CARD: &[u8] = stroke!(
    "M4 5h16a2 2 0 0 1 2 2v10a2 2 0 0 1-2 2H4a2 2 0 0 1-2-2V7a2 2 0 0 1 2-2zM2 10h20M6 15h4"
);
pub(super) const PENCIL: &[u8] = include_bytes!("../../../../assets/logo/factorseal-pencil.svg");
pub(super) const MARK: &[u8] = include_bytes!("../../../../assets/logo/factorseal-mark.svg");
pub(super) const PRINT: &[u8] = stroke!(
    "M5.6 4.4A10 10 0 0 1 21.9 11M2 13a12 12 0 0 1 1-5.4M4.2 18.2C5.3 16 5 13.7 5.3 11A6.8 6.8 0 0 1 16 6.6M18.4 9.6c.9 2.5.2 6 .9 8.1M7.2 20.5c1.4-3 1.2-5.7 1.4-8.9a3.45 3.45 0 0 1 6.9.3l.1 2.4M15.5 17.7l-.7 3.2M12 12c0 3.4-.3 6.6-1.5 10"
);

impl Mobile {
    pub(super) fn symbol_tile(&self, icon: &'static [u8]) -> Div {
        div()
            .flex_none()
            .size(px(48.))
            .rounded_xl()
            .bg(self.colors.panel)
            .flex()
            .items_center()
            .justify_center()
            .child(svg().data(icon).size(px(23.)).text_color(self.colors.fg))
    }

    pub(super) fn icon_button(
        &self,
        id: impl Into<ElementId>,
        label: impl Into<SharedString>,
        icon: &'static [u8],
        action: impl Fn(&mut Self, &mut Window, &mut Context<Self>) + 'static,
        cx: &mut Context<Self>,
    ) -> Stateful<Div> {
        let color = self.colors.fg;
        let active = self.colors.panel;
        let id = id.into();
        let scale = 1. - 0.12 * self.motion.squeeze(&id);
        div()
            .id(id)
            .role(Role::Button)
            .aria_label(label)
            .flex()
            .flex_none()
            .items_center()
            .justify_center()
            .size(px(48.))
            .rounded_xl()
            .when(
                self.preferences.reduced_motion || cx.reduce_motion(),
                |button| button.active(move |style| style.bg(active).opacity(0.7)),
            )
            .when(
                !self.preferences.reduced_motion && !cx.reduce_motion(),
                |r| {
                    let radii = gpui::Corners::all(0.75);
                    r.relative().child(self.contact_on(cx, radii, Face::Flat))
                },
            )
            .child(
                svg()
                    .data(icon)
                    .size(px(21.))
                    .with_transformation(gpui::Transformation::scale(gpui::size(scale, scale)))
                    .text_color(color),
            )
            .when(icon == EYE, |d| d.relative().child(Self::tap_only(cx)))
            .on_click(cx.listener(move |this, _, window, cx| {
                if !this.busy && this.epoch == EPOCH.load(Ordering::Acquire) {
                    this.last_input = Instant::now();
                    cx.stop_propagation();
                    action(this, window, cx);
                    cx.notify();
                }
            }))
    }

    pub(super) fn input_group(&self, key: &str, window: &Window, cx: &App) -> Div {
        let focused = self
            .inputs
            .get(key)
            .is_some_and(|input| input.focus_handle(cx).is_focused(window));
        div()
            .flex()
            .items_center()
            .w_full()
            .min_h(px(52.))
            .rounded_xl()
            .border_1()
            .border_color(if focused {
                self.colors.fg
            } else {
                self.colors.line
            })
            .bg(self.colors.panel)
    }
}

pub(super) const FILE: &[u8] =
    stroke!("M14 3H6a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V9zM14 3v6h6M8 13h8M8 17h5");
pub(super) const TRASH: &[u8] =
    stroke!("M3 6h18M9 6V3h6v3M5 6l1 13a2 2 0 0 0 2 2h8a2 2 0 0 0 2-2l1-13M10 10v7M14 10v7");

impl Mobile {
    pub(super) fn choice_tile(
        &self,
        label: &'static str,
        glyph: &'static [u8],
        selected: Option<bool>,
        action: impl Fn(&mut Self, &mut Window, &mut Context<Self>) + 'static,
        cx: &mut Context<Self>,
    ) -> Stateful<Div> {
        let active = selected == Some(true);
        let base = if active {
            self.colors.fg
        } else {
            self.colors.panel
        };
        self.button_on(label, label, BUTTON_RADII, Face::Solid(base), action, cx)
            .flex_1()
            .min_w_0()
            .min_h(px(56.))
            .px_3()
            .py_2()
            .justify_start()
            .gap_2()
            .when_some(selected, |b, checked| {
                b.aria_toggled(if checked {
                    Toggled::True
                } else {
                    Toggled::False
                })
            })
            .when(active, |b| b.text_color(self.colors.bg))
            .child(
                svg()
                    .data(if active { CHECK } else { glyph })
                    .size(px(20.))
                    .flex_none()
                    .text_color(if active {
                        self.colors.bg
                    } else {
                        self.colors.fg
                    }),
            )
            .child(div().min_w_0().flex_1().text_sm().child(label))
    }

    /// A box with room for more than a short label beside it.
    pub(super) fn check_row(
        &self,
        id: impl Into<ElementId>,
        label: impl Into<SharedString>,
        checked: bool,
        content: impl IntoElement,
        toggle: impl Fn(&mut Self, &mut Window, &mut Context<Self>) + 'static,
        cx: &mut Context<Self>,
    ) -> Stateful<Div> {
        let check = div()
            .flex_none()
            .size(px(22.))
            .border_1()
            .rounded_md()
            .border_color(self.colors.muted)
            .flex()
            .items_center()
            .justify_center()
            .when(checked, |d| {
                d.bg(self.colors.fg)
                    .border_color(self.colors.fg)
                    .child(svg().data(CHECK).size(px(16.)).text_color(self.colors.bg))
            });
        self.button_surface(id, label, gpui::Corners::all(0.5), toggle, cx)
            .role(Role::CheckBox)
            .aria_toggled(if checked {
                Toggled::True
            } else {
                Toggled::False
            })
            .bg(self.colors.bg)
            .px_1()
            .gap_3()
            .justify_start()
            .child(check)
            .child(div().min_w_0().flex_1().child(content))
    }

    pub(super) fn check_option(
        &self,
        id: &'static str,
        label: &'static str,
        checked: bool,
        toggle: impl Fn(&mut Self, &mut Window, &mut Context<Self>) + 'static,
        cx: &mut Context<Self>,
    ) -> Stateful<Div> {
        self.check_row(id, label, checked, label, toggle, cx)
    }

    pub(super) fn segments<const N: usize>(
        &self,
        id: &'static str,
        labels: [&'static str; N],
        selected: usize,
        select: impl Fn(&mut Self, usize, &mut Window, &mut Context<Self>) + Copy + 'static,
        cx: &mut Context<Self>,
    ) -> Div {
        let still = self.preferences.reduced_motion || cx.reduce_motion();
        let choosing = self.motion.choosing(id);
        let shown = choosing.map_or(selected, |choosing| choosing.index);
        let held = |index: usize| self.motion.pressed(&(id, index).into());
        let fraction = 1. / f32::from(u16::try_from(N).unwrap_or(1));
        let offset = fraction * f32::from(u16::try_from(shown).unwrap_or_default());
        let give = if choosing.is_some() || held(shown) {
            2.
        } else {
            0.
        };
        let thumb = div()
            .id("thumb")
            .absolute()
            .inset(px(give))
            .rounded_lg()
            .bg(self.colors.bg)
            .shadow_sm()
            .when(!still, |thumb| {
                let snap = || gpui::Motion::spring(motion::SNAP);
                thumb.transitions(move |t| t.top(snap()).bottom(snap()).left(snap()).right(snap()))
            });
        let mut row = div().relative().flex().w_full().child(
            div()
                .id(id)
                .absolute()
                .top_0()
                .bottom_0()
                .left(gpui::relative(offset))
                .w(gpui::relative(fraction))
                .when(!still, |place| {
                    place.transitions(|t| t.left(gpui::Motion::spring(motion::GLIDE)))
                })
                .child(thumb),
        );
        for (index, label) in labels.into_iter().enumerate() {
            let active = index == shown;
            row = row.child(
                self.button_on(
                    (id, index),
                    label,
                    gpui::Corners::all(0.5),
                    Face::Custom,
                    move |this, window, cx| {
                        if index != selected {
                            select(this, index, window, cx);
                        }
                    },
                    cx,
                )
                .flex_1()
                .px_1()
                .bg(gpui::transparent_black())
                .text_color(if active {
                    self.colors.fg
                } else {
                    self.colors.muted
                })
                .when(!still, |label| {
                    label
                        .opacity(if !active && held(index) { 0.5 } else { 1. })
                        .transitions(|t| t.text_color(motion::quick()).opacity(motion::quick()))
                })
                .aria_toggled(if index == selected {
                    Toggled::True
                } else {
                    Toggled::False
                })
                .child(label),
            );
        }
        let row = row.child(Self::choose_by_sliding(id, N, selected, select, cx));
        div()
            .flex_none()
            .p_1()
            .rounded_xl()
            .bg(self.colors.panel)
            .child(row)
    }
}

pub(super) const SHIELD: &[u8] =
    stroke!("M12 2 3.5 5.5V11c0 5 3.8 8.8 8.5 11 4.7-2.2 8.5-6 8.5-11V5.5zM8.5 11.5l2.4 2.4 4.9-5");
pub(super) const PASSWORD: &[u8] = stroke!(
    "M5 5h14a2 2 0 0 1 2 2v10a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V7a2 2 0 0 1 2-2zM7 12h.3M11.9 12h.3M16.8 12h.3"
);

pub(super) const SAVE_FILE: &[u8] =
    stroke!("M12 3v12M7 10l5 5 5-5M4 15v4a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2v-4");

pub(super) const DIGITS: &[u8] = stroke!("M5 9h15M4 15h15M10 4 7 20M17 4l-3 16");
pub(super) const SYMBOLS: &[u8] = stroke!("M12 4v16M5 8l14 8M5 16l14-8");

pub(super) const MOBILE: &[u8] =
    stroke!("M7 2h10a2 2 0 0 1 2 2v16a2 2 0 0 1-2 2H7a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2zM11 18h2");
pub(super) const PASTE: &[u8] =
    stroke!("M9 4H7a2 2 0 0 0-2 2v13a2 2 0 0 0 2 2h10a2 2 0 0 0 2-2V6a2 2 0 0 0-2-2h-2M9 2h6v4H9z");
pub(super) const SCAN: &[u8] =
    stroke!("M3 8V5q0-2 2-2h3M16 3h3q2 0 2 2v3M21 16v3q0 2-2 2h-3M8 21H5q-2 0-2-2v-3M4 12h16");
pub(super) const QR: &[u8] =
    stroke!("M3 3h6v6H3zM15 3h6v6h-6zM3 15h6v6H3zM15 15h2v2h4M15 21h2M21 13v1M21 21h.1");
pub(super) const SYNC: &[u8] =
    stroke!("M3 11a9 9 0 0 1 16-5l2 2M21 3v5h-5M21 13a9 9 0 0 1-16 5l-2-2M3 21v-5h5");
pub(super) const MINUS: &[u8] = stroke!("M5 12h14");
pub(super) const BOOK: &[u8] =
    stroke!("M19 3H7a3 3 0 0 0-3 3v12a3 3 0 0 0 3 3h12zM4 18a3 3 0 0 1 3-3h12M9 8h5");
pub(super) const BANK: &[u8] = stroke!("M2 9l10-6 10 6zM5 12v6M12 12v6M19 12v6M3 21h18");
pub(super) const TERMINAL: &[u8] = stroke!(
    "M4 4h16a1 1 0 0 1 1 1v14a1 1 0 0 1-1 1H4a1 1 0 0 1-1-1V5a1 1 0 0 1 1-1zM7 9l3 3-3 3M13 15h4"
);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identifiers_wrap_without_losing_the_domain_port_or_graphemes() {
        let address = "https://accounts.longname0123456789.example.invalid:8443";
        let label = breakable(address);
        assert!(label.contains(".\u{200b}example.\u{200b}"));
        assert!(label.contains(":8443"));
        assert_eq!(label.replace('\u{200b}', ""), address);
        assert!(breakable("123456789e\u{301}a").contains("e\u{301}\u{200b}a"));
        assert_eq!(breakable("123456789👩‍💻hey"), "123456789👩‍💻\u{200b}hey");
    }
}
