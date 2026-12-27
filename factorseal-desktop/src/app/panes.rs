use super::*;
use crate::settings::PaneSizes;
use gpui::Focusable as _;
use gpui::{DispatchPhase, MouseButton, Pixels};

// A 40-unit control between the same 12-unit insets as the full sidebar.
const RAIL: f32 = 64.;
const SIDEBAR_MIN: f32 = 216.;
const LIST_MIN: f32 = 216.;
const DETAIL_MIN: f32 = 448.;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Split {
    Sidebar,
    List,
}

#[derive(Clone, Copy)]
struct Drag {
    split: Split,
    origin: Pixels,
    initial: f32,
    limit: f32,
    width: f32,
}

#[derive(Default)]
pub(super) struct Layout {
    available: f32,
    visible: PaneSizes,
    drag: Option<Drag>,
}

impl Layout {
    pub(super) fn single(&self) -> bool {
        self.available < 720.
    }

    pub(super) fn collapsed(&self) -> bool {
        !self.single() && self.visible.collapsed
    }

    pub(super) fn compact(&self) -> bool {
        self.available < if self.collapsed() { 760. } else { 960. }
    }

    pub(super) fn fit(&mut self, window: &Window, cx: &App) {
        let unit = crate::appearance::rem_size(cx) / 16.;
        self.available = window.viewport_size().width / unit;
        self.visible = crate::appearance::current(cx).panes;
        if self.single() || !window.is_window_active() {
            self.drag = None;
        }
        if let Some(drag) = self.drag {
            match drag.split {
                Split::Sidebar => self.visible.sidebar = drag.width,
                Split::List => self.visible.list = drag.width,
            }
        }
        self.constrain();
    }

    // Clamp only the presentation. Enlarging the window restores the user's widths.
    fn constrain(&mut self) {
        let reserve = if self.compact() {
            384.
        } else {
            LIST_MIN + DETAIL_MIN
        };
        self.visible.sidebar = if self.collapsed() {
            RAIL
        } else {
            self.visible.sidebar.clamp(
                SIDEBAR_MIN,
                (self.available - reserve).clamp(SIDEBAR_MIN, 400.),
            )
        };
        self.visible.list = self.visible.list.clamp(
            LIST_MIN,
            (self.available - self.visible.sidebar - DETAIL_MIN).clamp(LIST_MIN, 540.),
        );
    }

    fn begin(&self, split: Split, origin: Pixels) -> Drag {
        let (initial, limit) = match split {
            Split::Sidebar => {
                let reserve = if self.compact() {
                    384.
                } else {
                    self.visible.list + DETAIL_MIN
                };
                (self.visible.sidebar, (self.available - reserve).min(400.))
            }
            Split::List => (
                self.visible.list,
                (self.available - self.visible.sidebar - DETAIL_MIN).min(540.),
            ),
        };
        Drag {
            split,
            origin,
            initial,
            width: initial,
            limit,
        }
    }
}

impl DesktopView {
    pub(super) fn toggle_sidebar(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.panes.single() || !self.is_unsealed() {
            return;
        }
        let collapsed = !self.panes.collapsed();
        if collapsed
            && self
                .vault_search
                .read(cx)
                .focus_handle(cx)
                .is_focused(window)
        {
            window.blur(cx);
        }
        self.panes.drag = None;
        crate::appearance::remember(|settings| settings.panes.collapsed = collapsed, cx);
        cx.notify();
    }

    pub(super) fn sidebar_toggle(cx: &mut Context<Self>) -> Button {
        button("toggle-sidebar")
            .ghost()
            .flex_none()
            .icon(IconName::PanelLeftClose)
            .tooltip("Collapse sidebar")
            .on_click(cx.listener(|view, _, window, cx| view.toggle_sidebar(window, cx)))
    }

    pub(super) fn navigation_label(
        row: gpui::Stateful<Div>,
        rail: bool,
        icon: NavigationIcon,
        label: &'static str,
        selected: bool,
    ) -> gpui::Stateful<Div> {
        let row = row.h_9().flex_none();
        if rail {
            row.child(icon.render(selected))
                .tooltip(move |window, cx| Tooltip::new(label).build(window, cx))
        } else {
            row.child(sidebar_label(icon, label, selected))
        }
    }

    pub(super) fn sidebar_mark(cx: &App) -> Div {
        // Keep the very same SVG box, inset and baseline across the width transition.
        h_flex()
            .w_10()
            .h_12()
            .flex_none()
            .justify_center()
            .items_center()
            .child(
                div()
                    .flex_none()
                    .child(brand_mark(46., cx.theme().foreground)),
            )
    }

    pub(super) fn rail_logo(cx: &mut Context<Self>) -> impl IntoElement {
        div()
            .id("toggle-sidebar")
            .role(gpui::Role::Button)
            .aria_label("Expand sidebar")
            .flex_none()
            .w_10()
            .h_12()
            .rounded_lg()
            .cursor_pointer()
            .active(|style| style.opacity(0.7))
            .child(Self::sidebar_mark(cx))
            .tooltip(|window, cx| Tooltip::new("Expand sidebar").build(window, cx))
            .on_click(cx.listener(|view, _, window, cx| view.toggle_sidebar(window, cx)))
    }

    pub(super) fn rail_search(cx: &mut Context<Self>) -> impl IntoElement {
        h_flex()
            .id("rail-search")
            .role(gpui::Role::Button)
            .aria_label("Search the vault")
            .mx_3()
            .w_10()
            .h_8()
            .flex_none()
            .items_center()
            .justify_center()
            .rounded_lg()
            .fill_control(false, cx)
            .child(search_icon(cx.theme().muted_foreground))
            .tooltip(|window, cx| Tooltip::new("Search the vault").build(window, cx))
            .on_click(cx.listener(|view, _, window, cx| view.focus_vault_search(window, cx)))
    }

    pub(super) fn sidebar_pane(
        &self,
        contents: &VaultContents,
        full: bool,
        cx: &mut Context<Self>,
    ) -> gpui::AnyElement {
        let width = rems(self.panes.visible.sidebar / 16.);
        let rail = self.panes.collapsed();
        let content = self
            .render_vault_sidebar(contents, full, cx)
            .into_any_element();
        if full {
            return div()
                .flex_1()
                .min_w_0()
                .h_full()
                .bg(cx.theme().sidebar)
                .child(content)
                .into_any_element();
        }
        let pane = div()
            .relative()
            .flex_none()
            .h_full()
            .bg(cx.theme().sidebar)
            .border_r_1()
            .border_color(cx.theme().sidebar_border)
            .child(
                div()
                    .size_full()
                    .overflow_hidden()
                    .child(div().h_full().w(width).child(content)),
            )
            .when(!rail, |pane| pane.child(self.divider(Split::Sidebar, cx)));
        if self.panes.drag.is_some() {
            pane.w(width).into_any_element()
        } else {
            crate::motion::change("sidebar-width", self.panes.visible.sidebar, move |value| {
                pane.w(rems(value / 16.))
            })
            .into_any_element()
        }
    }

    pub(super) fn list_pane(&self, cx: &mut Context<Self>) -> Div {
        div()
            .relative()
            .flex_none()
            .h_full()
            .w(rems(self.panes.visible.list / 16.))
            .border_r_1()
            .border_color(cx.theme().border)
            .child(self.divider(Split::List, cx))
    }

    fn divider(&self, split: Split, cx: &mut Context<Self>) -> impl IntoElement {
        let active = self.panes.drag.is_some_and(|drag| drag.split == split);
        let id = match split {
            Split::Sidebar => "sidebar-divider",
            Split::List => "list-divider",
        };
        let ink = cx.theme().foreground;
        let handle = div()
            .id(id)
            .absolute()
            .right(px(-6.))
            .top_0()
            .bottom_0()
            .w(px(11.))
            .occlude()
            .cursor_col_resize()
            .flex()
            .justify_center()
            .group(id)
            .child(
                div()
                    .h_full()
                    .w(px(2.))
                    .rounded_full()
                    .bg(if active {
                        ink.opacity(0.76)
                    } else {
                        gpui::transparent_black()
                    })
                    .when(!active, |bar| {
                        bar.group_hover(id, |s| s.bg(ink.opacity(0.38)))
                    }),
            )
            .on_mouse_down(
                MouseButton::Left,
                cx.listener(move |view, event: &gpui::MouseDownEvent, window, cx| {
                    window.prevent_default();
                    cx.stop_propagation();
                    if event.click_count == 2 {
                        view.panes.drag = None;
                        crate::appearance::remember(
                            |settings| match split {
                                Split::Sidebar => {
                                    settings.panes.sidebar = PaneSizes::default().sidebar;
                                }
                                Split::List => settings.panes.list = PaneSizes::default().list,
                            },
                            cx,
                        );
                    } else {
                        view.panes.drag = Some(view.panes.begin(split, event.position.x));
                    }
                    cx.notify();
                }),
            );
        gpui::deferred(handle)
    }

    fn end_resize(&mut self, cx: &mut Context<Self>) {
        if let Some(drag) = self.panes.drag.take() {
            if (drag.width - drag.initial).abs() >= 0.5 {
                crate::appearance::remember(
                    |settings| match drag.split {
                        Split::Sidebar => settings.panes.sidebar = drag.width,
                        Split::List => settings.panes.list = drag.width,
                    },
                    cx,
                );
            }
            cx.notify();
        }
    }

    pub(super) fn track_resize(&self, vault: Div, cx: &mut Context<Self>) -> Div {
        if self.panes.drag.is_none() {
            return vault;
        }
        let moving = cx.entity().downgrade();
        let released = moving.clone();
        let tracker = gpui::canvas(
            |_, _, _| (),
            move |_, (), window, _| {
                window.on_mouse_event::<gpui::MouseMoveEvent>(move |event, phase, _, cx| {
                    if phase != DispatchPhase::Capture {
                        return;
                    }
                    let _ = moving.update(cx, |view, cx| {
                        if !event.dragging() {
                            view.end_resize(cx);
                            return;
                        }
                        if let Some(drag) = &mut view.panes.drag {
                            let delta = (event.position.x - drag.origin)
                                / (crate::appearance::rem_size(cx) / 16.);
                            let min = match drag.split {
                                Split::Sidebar => SIDEBAR_MIN,
                                Split::List => LIST_MIN,
                            };
                            drag.width = (drag.initial + delta)
                                .round()
                                .clamp(min, drag.limit.max(min));
                            cx.notify();
                            cx.stop_propagation();
                        }
                    });
                });
                window.on_mouse_event::<gpui::MouseUpEvent>(move |event, phase, _, cx| {
                    if phase == DispatchPhase::Capture && event.button == MouseButton::Left {
                        let _ = released.update(cx, Self::end_resize);
                        cx.stop_propagation();
                    }
                });
            },
        );
        vault.child(
            div()
                .absolute()
                .inset_0()
                .occlude()
                .cursor_col_resize()
                .child(tracker.size_full()),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn layout(width: f32, collapsed: bool) -> Layout {
        let mut panes = Layout {
            available: width,
            visible: PaneSizes {
                collapsed,
                sidebar: 340.,
                list: 410.,
            },
            drag: None,
        };
        panes.constrain();
        panes
    }

    #[test]
    fn resizing_never_consumes_the_detail_view() {
        for width in 960_u16..=1600 {
            for collapsed in [true, false] {
                let panes = layout(f32::from(width), collapsed);
                let remaining = panes.available - panes.visible.sidebar - panes.visible.list;
                assert!(remaining >= DETAIL_MIN);
                assert!(panes.visible.list >= LIST_MIN);
                assert_eq!(
                    panes
                        .begin(Split::List, px(0.))
                        .limit
                        .min(panes.visible.list),
                    panes.visible.list
                );
            }
        }
    }

    #[test]
    fn collapse_frees_space_and_keeps_the_list_width_when_possible() {
        let wide = layout(1320., false);
        let rail = layout(1320., true);
        assert_eq!(rail.visible.sidebar, RAIL);
        assert_eq!(wide.visible.list, rail.visible.list);
        assert!(layout(850., false).compact());
        assert!(!layout(850., true).compact());
        assert!(layout(700., true).single());
        assert!(!layout(700., true).collapsed());
    }
}
