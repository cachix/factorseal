//! Touch sizing for the protected editor shared with Desktop.
use gpui::{App, ColorExt, Div, Hsla, SharedString, Stateful, Window, prelude::*};

pub(super) const INPUT_HEIGHT: gpui::Rems = gpui::rems(3.25);
pub(super) const WRAPPED_INPUT_HEIGHT: gpui::Rems = gpui::rems(7.5);
pub(super) const INPUT_PADDING: gpui::Rems = gpui::rems(0.875);

#[allow(dead_code)]
pub(super) enum InputEvent {
    Change,
    PressEnter { secondary: bool, shift: bool },
    Blur,
}

pub(super) struct InputTheme {
    pub foreground: Hsla,
    pub muted_foreground: Hsla,
    pub selection: Hsla,
}

pub(super) trait ActiveTheme {
    fn theme(&self) -> InputTheme;
}
impl ActiveTheme for App {
    fn theme(&self) -> InputTheme {
        let colors = self.global::<super::Colors>();
        InputTheme {
            foreground: colors.fg,
            muted_foreground: colors.muted,
            selection: colors.fg.opacity(0.18),
        }
    }
}
pub(super) trait TypeScale: Styled + Sized {
    fn text_body(self) -> Self {
        self.text_base()
    }
    fn text_caption(self) -> Self {
        self.text_sm()
    }
}
impl<T: Styled> TypeScale for T {}
pub(super) fn input_background(cx: &App) -> Hsla {
    cx.global::<super::Colors>().panel
}
pub(super) fn text_field(input: Div, focused: bool, _: &Window, cx: &App) -> Div {
    let colors = cx.global::<super::Colors>();
    input
        .min_h(gpui::px(52.))
        .rounded_xl()
        .border_1()
        .border_color(if focused { colors.fg } else { colors.line })
}
pub(super) fn truncation_tip(row: Stateful<Div>, _: SharedString) -> Stateful<Div> {
    row
}
