use std::time::Duration;

use gpui::{
    Animation, AnimationElement, AnimationExt as _, ElementId, Hsla, IntoElement, ParentElement,
    Styled,
};
use gpui_component::animation::ease_out_cubic;

const ENTER_DURATION: Duration = Duration::from_millis(160);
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

// Sample the transition while GPUI has the parent element's state in scope.
// The first render starts at the target, so mounting a row never flashes.
#[derive(IntoElement)]
struct AnimatedValue<T: gpui_base::Interpolate + PartialEq + 'static> {
    id: ElementId,
    target: T,
    render: Box<dyn FnOnce(T) -> gpui::AnyElement>,
}

impl<T: gpui_base::Interpolate + PartialEq + 'static> gpui::RenderOnce for AnimatedValue<T> {
    fn render(self, window: &mut gpui::Window, cx: &mut gpui::App) -> impl IntoElement {
        let value = gpui_base::transition(
            self.id,
            self.target,
            gpui_base::Transition::new(ENTER_DURATION),
            window,
            cx,
        );
        (self.render)(value)
    }
}

pub(crate) fn change<T, E>(
    id: impl Into<ElementId>,
    target: T,
    render: impl FnOnce(T) -> E + 'static,
) -> impl IntoElement
where
    T: gpui_base::Interpolate + PartialEq + 'static,
    E: IntoElement,
{
    AnimatedValue {
        id: id.into(),
        target,
        render: Box::new(move |value| render(value).into_any_element()),
    }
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
