use std::time::Duration;

use gpui::{
    Animation, AnimationElement, AnimationExt as _, ElementId, Hsla, IntoElement, Motion,
    ParentElement, Styled,
};
use gpui_component::animation::ease_out_cubic;

const ENTER_DURATION: Duration = Duration::from_millis(160);
const HOVER_DURATION: Duration = Duration::from_millis(120);
pub(crate) const LEAVE_DURATION: Duration = Duration::from_millis(140);

pub(crate) fn enter<E: IntoElement + Styled + 'static>(
    id: impl Into<ElementId>,
    element: E,
) -> AnimationElement<E> {
    element.with_animation(
        id,
        Animation::new(ENTER_DURATION).with_easing(ease_out_cubic),
        |element, delta| element.opacity(0.32 + 0.68 * delta),
    )
}

pub(crate) fn fade<E: IntoElement + Styled + 'static>(
    id: impl Into<ElementId>,
    element: E,
) -> AnimationElement<E> {
    element.with_animation(
        id,
        Animation::new(ENTER_DURATION).with_easing(ease_out_cubic),
        Styled::opacity,
    )
}

pub(crate) fn leave<E: IntoElement + Styled + 'static>(
    id: impl Into<ElementId>,
    element: E,
) -> AnimationElement<E> {
    element.with_animation(id, Animation::new(LEAVE_DURATION), |element, delta| {
        element.opacity(1. - delta * delta)
    })
}

pub(crate) fn change() -> Motion {
    Motion::new(ENTER_DURATION).with_easing(ease_out_cubic)
}

pub(crate) fn hover() -> Motion {
    Motion::new(HOVER_DURATION).with_easing(ease_out_cubic)
}

pub(crate) fn copy_check(copy: u64, color: Hsla) -> impl IntoElement {
    gpui::div().size_4().child(
        gpui::div()
            .h_full()
            .overflow_hidden()
            .child(
                gpui_component::Icon::new(gpui_component::IconName::Check)
                    .size_4()
                    .text_color(color),
            )
            .with_animation(
                ("copy-check", copy),
                Animation::new(Duration::from_millis(180)),
                |clip, t| clip.w(gpui::relative(t)),
            ),
    )
}
