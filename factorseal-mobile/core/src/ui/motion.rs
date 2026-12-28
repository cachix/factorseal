//! Transitions retain only layout state. Sealing always drops the visible page immediately.
use super::transfer::Origin;
use super::*;
use std::{cell::Cell, rc::Rc};

// A pan must stay with GPUI's native fling recognizer. Observe the initial
// contact, then release its highlight on the synthesized tap or first pan.
#[derive(Clone, Copy)]
struct Press {
    bounds: Bounds<gpui::Pixels>,
    origin: Point<gpui::Pixels>,
    start: Instant,
    release: Option<Instant>,
}

impl Press {
    fn level(self, now: Instant) -> f32 {
        let age = now.saturating_duration_since(self.start).as_secs_f32();
        let down = (age / 0.11).min(1.);
        // Unclaimed touches don't deliver an end if Android cancels the stream.
        let up = self.release.unwrap_or(self.start + Duration::from_secs(2));
        let fade = now
            .saturating_duration_since(up.max(self.start + Duration::from_millis(128)))
            .as_secs_f32();
        (1. - (1. - down).powi(3)) * (1. - fade / 0.21).max(0.).powi(2)
    }
    fn extent(self, now: Instant) -> f32 {
        let age = now.saturating_duration_since(self.start).as_secs_f32();
        let t = (age / 0.38).min(1.);
        1. - (1. - t).powi(3)
    }

    fn paint(self, now: Instant, corners: gpui::Corners<f32>, window: &mut Window) {
        let strength = self.level(now);
        let extent = self.extent(now);
        if strength < 1. || extent < 1. {
            window.request_animation_frame();
        }
        if strength <= 0. {
            return;
        }
        let color = gpui::hsla(0., 0., 0.5, 0.32 * strength);
        let bounds = self.bounds;
        let radii = corners.map(|r| window.rem_size() * *r);
        if extent >= 1. {
            let mut quad = PaintQuad::new(bounds).background(color);
            quad.corner_radii = radii;
            window.paint_quad(quad);
            return;
        }
        let width = f32::from(bounds.size.width);
        let height = f32::from(bounds.size.height);
        let x = f32::from(self.origin.x - bounds.left());
        let y = f32::from(self.origin.y - bounds.top());
        let radius = extent * x.max(width - x).hypot(y.max(height - y));
        let top = (y - radius).max(0.);
        let bottom = (y + radius).min(height);
        // Intersect the expanding disk with the row, including its four
        // independent corners. One convex path, no offscreen texture.
        let inset = |d: f32, r: gpui::Pixels| {
            let r = f32::from(r).min(height * 0.5).min(width * 0.5);
            if d >= r {
                0.
            } else {
                r - (d * (2. * r - d)).max(0.).sqrt()
            }
        };
        let mut points = [Point::default(); 82];
        let mut count = 0;
        for step in 0..=40u8 {
            let t = f32::from(step) / 40.;
            let v = top + (bottom - top) * t * t * (3. - 2. * t);
            let half = (radius * radius - (v - y).powi(2)).max(0.).sqrt();
            let left = (x - half)
                .max(inset(v, radii.top_left))
                .max(inset(height - v, radii.bottom_left));
            let right = (x + half)
                .min(width - inset(v, radii.top_right))
                .min(width - inset(height - v, radii.bottom_right));
            if right > left {
                points[count] = bounds.origin + point(px(left), px(v));
                points[81 - count] = bounds.origin + point(px(right), px(v));
                count += 1;
            }
        }
        if count > 1 {
            points.copy_within(82 - count.., count);
            let mut path = gpui::PathBuilder::fill();
            path.add_polygon(&points[..2 * count], true);
            if let Ok(path) = path.build() {
                window.paint_path(path, color);
            }
        }
    }
}

#[derive(Clone, Copy)]
struct Pull {
    start: f32,
    from: f32,
    last: f32,
    time: Instant,
    speed: f32,
}

impl Pull {
    fn new(y: f32, offset: f32) -> Self {
        Self {
            start: y,
            from: offset,
            last: y,
            time: Instant::now(),
            speed: 0.,
        }
    }
}

fn should_dismiss(offset: f32, height: f32, speed: f32) -> bool {
    speed > -420. && (offset > (height * 0.31).clamp(52., 116.) || (offset > 14. && speed > 650.))
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct Route {
    page: std::mem::Discriminant<Page>,
    depth: i8,
    tab: i8,
}

impl Route {
    fn new(page: &Page, setup: bool) -> Self {
        let (depth, tab) = match page {
            Page::Access if setup => (2, 0),
            Page::Home => (0, 0),
            Page::Devices(_) => (0, 1),
            Page::Pairing { .. } => (1, 1),
            Page::More => (0, 2),
            Page::Item(p) if p.editing => (2, 0),
            _ => (1, 0),
        };
        Self {
            page: std::mem::discriminant(page),
            depth,
            tab,
        }
    }
}

#[derive(Clone, Copy)]
struct Travel {
    start: Instant,
    from: f32,
    to: f32,
    seconds: f32,
}

impl Travel {
    fn sample(self, now: Instant) -> (f32, bool) {
        let t = (now.duration_since(self.start).as_secs_f32() / self.seconds).min(1.);
        (self.to + (self.from - self.to) * (1. - t).powi(3), t < 1.)
    }
}

#[derive(Default)]
pub(super) struct Motion {
    route: Option<Route>,
    slide: Option<Travel>,
    sheet: Option<Travel>,
    drag: Option<Pull>,
    measured: Rc<Cell<f32>>,
    edge: Option<Travel>,
    back: Option<Swipe>,
    contact: Option<Press>,
    visible: bool,
    closing: bool,
    pub(super) tab_change: bool,
    offset: f32,
    height: f32,
}

impl Motion {
    // A control can pass under a stationary finger while a sheet or Back
    // preview is moving. A second pointer must not activate that control.
    pub(super) fn accepts_tap(&self) -> bool {
        !self.closing && self.back.is_none() && self.drag.is_none()
    }

    fn open_sheet(&mut self, visible: bool, now: Instant, reduced: bool) {
        if visible != self.visible {
            self.visible = visible;
            self.drag = None;
            self.contact = None;
            self.edge = None;
            self.closing = false;
            self.measured.set(0.);
            self.offset = 0.;
            self.sheet = (visible && !reduced).then_some(Travel {
                start: now,
                from: 1.,
                to: 0.,
                seconds: 0.31,
            });
        }
    }

    fn settle(&mut self, close: bool, reduced: bool) {
        self.drag = None;
        self.closing = close;
        self.sheet = Some(Travel {
            start: Instant::now(),
            from: (self.offset / self.height.max(1.)).clamp(0., 1.),
            to: if close { 1. } else { 0. },
            seconds: if reduced {
                0.001
            } else if close {
                0.19
            } else {
                0.24
            },
        });
    }

    fn pull(&mut self, y: f32) {
        if let Some(drag) = &mut self.drag {
            let now = Instant::now();
            let dt = now.duration_since(drag.time).as_secs_f32();
            if dt >= 0.003 {
                drag.speed = 0.35 * drag.speed + 0.65 * (y - drag.last) / dt;
                drag.last = y;
                drag.time = now;
            }
            self.offset = (drag.from + y - drag.start).clamp(0., self.height.max(1.));
        }
    }

    fn release(&mut self, reduced: bool) {
        if let Some(drag) = self.drag {
            let speed = if drag.time.elapsed() < Duration::from_millis(85) {
                drag.speed
            } else {
                0.
            };
            self.settle(should_dismiss(self.offset, self.height, speed), reduced);
        }
    }
}

impl Mobile {
    pub(super) fn has_sheet(&self) -> bool {
        self.quick.is_some()
            || matches!(
                self.menu,
                Some(Menu::New | Menu::Timer(_) | Menu::Device(_))
            )
            || matches!(&self.page, Page::Item(p) if p.picker.is_some() || p.has_actions() || self.menu == Some(Menu::Item))
            || matches!(&self.page, Page::Transfer(_) if matches!(self.menu, Some(Menu::Format | Menu::DiscardReview | Menu::ReplaceImport)))
    }

    pub(super) fn animate(&mut self, window: &mut Window, cx: &mut Context<Self>) -> f32 {
        let now = Instant::now();
        let reduced = self.preferences.reduced_motion || cx.reduce_motion();
        let visible = self.has_sheet();
        let route = Route::new(
            &self.page,
            self.setup_mode.is_some() || self.unlock_step == super::UnlockStep::Password,
        );
        let viewport = f32::from(self.available_height(window)).max(1.);
        if self.motion.closing && self.intercept_field_close(cx) {
            self.motion.settle(false, reduced);
        }
        let motion = &mut self.motion;
        if matches!(self.page, Page::Starting) {
            *motion = Motion::default();
        } else if reduced {
            motion.slide = None;
            motion.edge = None;
            motion.contact = None;
        } else if let Some(previous) = motion.route
            && previous != route
        {
            motion.contact = None;
            motion.edge = None;
            motion.back = None;
            motion.tab_change = previous.depth == 0 && route.depth == 0;
            let forward = (route.depth, route.tab) > (previous.depth, previous.tab);
            motion.slide = Some(Travel {
                start: now,
                from: if forward { 1. } else { -1. },
                to: 0.,
                seconds: if motion.tab_change { 0.12 } else { 0.26 },
            });
        }
        motion.route = Some(route);
        if motion
            .contact
            .is_some_and(|p| now > p.start && p.level(now) == 0.)
        {
            motion.contact = None;
        }
        let mut slide = 0.;
        if let Some(travel) = motion.slide {
            let (offset, active) = travel.sample(now);
            slide = offset;
            if active {
                window.request_animation_frame();
            } else {
                motion.slide = None;
            }
        }
        motion.open_sheet(visible, now, reduced);
        motion.height = if motion.measured.get() > 0. {
            motion.measured.get()
        } else {
            viewport
        };
        if let Some(travel) = motion.sheet {
            let (offset, active) = if reduced {
                (travel.to, false)
            } else {
                travel.sample(now)
            };
            motion.offset = offset * motion.height;
            if active {
                window.request_animation_frame();
            } else if motion.closing {
                self.finish_dismiss(cx);
                self.motion.open_sheet(false, now, reduced);
            } else {
                motion.sheet = None;
            }
        }
        slide
    }

    pub(super) fn dismiss_sheet(&mut self, cx: &mut Context<Self>) {
        if self.intercept_field_close(cx) {
            return;
        }
        if self.preferences.reduced_motion || cx.reduce_motion() {
            self.finish_dismiss(cx);
        } else if !self.motion.closing {
            self.motion.settle(true, false);
            cx.notify();
        }
    }

    // GPUI cancels a pending long press on a pan. Claim only Started so
    // lifting the finger cannot also reveal, edit or follow a link.
    pub(super) fn hold_action<F: Fn(&mut Self, &mut Context<Self>) + 'static>(
        in_sheet: bool,
        action: F,
        cx: &Context<Self>,
    ) -> impl IntoElement + use<F> {
        let view = cx.weak_entity();
        gpui::canvas(
            |bounds, window, _| window.insert_hitbox(bounds, gpui::HitboxBehavior::Normal),
            move |_, hit, window, _| {
                window.on_mouse_event(move |event: &gpui::LongPressEvent, phase, window, cx| {
                    if phase.bubble()
                        && event.phase == gpui::TouchPhase::Started
                        && !window.default_prevented()
                        && hit.is_hovered_at(event.start_position, window)
                    {
                        window.prevent_default();
                        cx.stop_propagation();
                        let _ = view.update(cx, |this, cx| {
                            // Claimed holds do not synthesize a mouse-up event.
                            if let Some(contact) = &mut this.motion.contact {
                                contact.release = Some(Instant::now());
                                cx.notify();
                            }
                            if this.busy
                                || !this.unsealed()
                                || this.epoch != EPOCH.load(Ordering::Acquire)
                                || this.has_sheet() != in_sheet
                                || !this.motion.accepts_tap()
                            {
                                return;
                            }
                            this.last_input = Instant::now();
                            action(this, cx);
                            cx.notify();
                        });
                    }
                });
            },
        )
        .absolute()
        .inset_0()
        .size_full()
    }

    // Do not reveal a secret on release after missing the hold-to-copy target.
    pub(super) fn tap_only(cx: &Context<Self>) -> impl IntoElement + use<> {
        Self::hold_action(false, |_, _| {}, cx)
    }

    // A tap's synthesized mouse down and up arrive together on release. Observe
    // the initial touch without claiming it so that the list can still scroll.
    pub(super) fn contact(&self, cx: &Context<Self>) -> impl IntoElement + use<> {
        self.contact_with_edges(cx, 0.5, 0.5)
    }

    pub(super) fn contact_with_edges(
        &self,
        cx: &Context<Self>,
        top: f32,
        bottom: f32,
    ) -> impl IntoElement + use<> {
        self.contact_with_corners(
            cx,
            gpui::Corners {
                top_left: top,
                top_right: top,
                bottom_left: bottom,
                bottom_right: bottom,
            },
        )
    }

    pub(super) fn contact_with_corners(
        &self,
        cx: &Context<Self>,
        radii: gpui::Corners<f32>,
    ) -> impl IntoElement + use<> {
        let view = cx.weak_entity();
        let contact = self.motion.contact;
        let enabled = !self.preferences.reduced_motion && !cx.reduce_motion();
        gpui::canvas(
            |bounds, window, _| window.insert_hitbox(bounds, gpui::HitboxBehavior::Normal),
            move |bounds, hit, window, _| {
                window.on_mouse_event(move |event: &gpui::TouchDragEvent, phase, window, cx| {
                    if enabled
                        && phase.bubble()
                        && event.phase == gpui::TouchPhase::Started
                        && bounds.contains(&event.position)
                        && hit.is_hovered_at(event.position, window)
                        && !window.default_prevented()
                    {
                        let _ = view.update(cx, |this, cx| {
                            let now = Instant::now();
                            this.last_input = now;
                            this.motion.contact = Some(Press {
                                bounds,
                                origin: event.position,
                                start: now,
                                release: None,
                            });
                            cx.notify();
                        });
                        cx.stop_propagation();
                    }
                });
                if let Some(press) = contact
                    && press.bounds == bounds
                {
                    press.paint(Instant::now(), radii, window);
                }
            },
        )
        .absolute()
        .inset_0()
        .size_full()
    }

    fn drag_surface(cx: &Context<Self>) -> impl IntoElement + use<> {
        let view = cx.weak_entity();
        gpui::canvas(
            |_, _, _| (),
            move |bounds, (), window, _| {
                window.on_mouse_event(move |event: &gpui::TouchDragEvent, phase, window, cx| {
                    if !phase.bubble() {
                        return;
                    }
                    let _ = view.update(cx, |this, cx| {
                        let m = &mut this.motion;
                        match event.phase {
                            gpui::TouchPhase::Started
                                if bounds.contains(&event.start_position) && !m.closing =>
                            {
                                m.sheet = None;
                                m.drag = Some(Pull::new(f32::from(event.position.y), m.offset));
                                window.prevent_default();
                            }
                            gpui::TouchPhase::Moved => m.pull(f32::from(event.position.y)),
                            gpui::TouchPhase::Ended => m.release(this.preferences.reduced_motion),
                            gpui::TouchPhase::Cancelled if m.drag.is_some() => {
                                m.settle(false, this.preferences.reduced_motion);
                            }
                            _ => return,
                        }
                        cx.notify();
                    });
                });
            },
        )
        .absolute()
        .inset_0()
        .size_full()
    }

    pub(super) fn grip(&self, cx: &mut Context<Self>) -> Stateful<Div> {
        div()
            .id("sheet-grip")
            .w_full()
            .relative()
            .h(px(48.))
            .child(Self::drag_surface(cx))
            .flex_none()
            .flex()
            .items_center()
            .justify_center()
            .child(
                div()
                    .w(px(38.))
                    .h(px(4.))
                    .rounded_full()
                    .bg(self.colors.line),
            )
            .on_mouse_down(
                MouseButton::Left,
                cx.listener(|this, event: &gpui::MouseDownEvent, _, _| {
                    if !this.motion.closing {
                        this.motion.sheet = None;
                        this.motion.drag =
                            Some(Pull::new(f32::from(event.position.y), this.motion.offset));
                    }
                }),
            )
    }

    pub(super) fn sheet(&self, sheet: Stateful<Div>, cx: &mut Context<Self>) -> Stateful<Div> {
        let measured = self.motion.measured.clone();
        let offset = self
            .motion
            .back
            .filter(|b| b.parent == Parent::Sheet)
            .map_or(self.motion.offset, |b| self.motion.height * b.progress);
        let shown = (1. - offset / self.motion.height.max(1.)).clamp(0., 1.);
        div()
            .id("action-overlay")
            .absolute()
            .inset_0()
            .occlude()
            .overflow_hidden()
            .flex()
            .flex_col()
            .justify_end()
            .bg(gpui::hsla(0., 0., 0., shown * 0.42))
            .on_mouse_move_all({
                let view = cx.weak_entity();
                move |event, phase, _, _, cx| {
                    if phase.bubble()
                        && let Some(view) = view.upgrade()
                        && view.read(cx).motion.drag.is_some()
                    {
                        view.update(cx, |this, cx| {
                            this.motion.pull(f32::from(event.position.y));
                            cx.notify();
                        });
                    }
                }
            })
            .on_mouse_up(
                MouseButton::Left,
                cx.listener(|this, _, _, cx| {
                    this.motion.release(this.preferences.reduced_motion);
                    cx.notify();
                }),
            )
            .on_mouse_up_out(
                MouseButton::Left,
                cx.listener(|this, _, _, cx| {
                    if this.motion.drag.is_some() {
                        this.motion.release(this.preferences.reduced_motion);
                        cx.notify();
                    }
                }),
            )
            .child(
                div()
                    .id("close-overlay")
                    .flex_1()
                    .w_full()
                    .on_click(cx.listener(|this, _, _, cx| this.dismiss_sheet(cx))),
            )
            .child(
                sheet
                    .on_prepaint(move |layout, _, _| {
                        measured.set(f32::from(layout.bounds.size.height));
                    })
                    .relative()
                    .top(px(offset))
                    .when(self.motion.closing, |s| {
                        s.occlude()
                            .on_mouse_down(MouseButton::Left, |_, window, cx| {
                                window.prevent_default();
                                cx.stop_propagation();
                            })
                    }),
            )
    }
}

// The preview is rebuilt from current redacted list data. Never keep an outgoing
// editor, a rendered image of the vault or a decrypted field to animate back.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Parent {
    Vault,
    Devices,
    Activity,
    Search,
    Settings,
    Sheet,
}

#[derive(Clone, Copy)]
struct Swipe {
    right: bool,
    parent: Parent,
    progress: f32,
    settle: Option<Travel>,
}

impl Swipe {
    fn release(&mut self, commit: bool) {
        let to = if commit { 1. } else { 0. };
        self.settle = Some(Travel {
            start: Instant::now(),
            from: self.progress,
            to,
            seconds: 0.09 + (self.progress - to).abs() * 0.13,
        });
    }
}

impl Mobile {
    fn back_target(&self) -> Option<Parent> {
        if self.has_sheet() {
            if matches!(&self.page, Page::Item(p) if p.nested_field_choice()) {
                return None;
            }
            return Some(Parent::Sheet);
        }
        if !self.unsealed() {
            return None;
        }
        match &self.page {
            Page::Activity(_) | Page::Settings(_) => Some(Parent::Settings),
            Page::Transfer(page) => page.returns_to().map(|origin| match origin {
                Origin::Vault => Parent::Vault,
                Origin::Settings => Parent::Settings,
            }),
            Page::Home if self.unfiltered.is_some() => Some(Parent::Search),
            Page::Pairing { .. } => Some(Parent::Devices),
            Page::More | Page::Devices(_) => Some(Parent::Vault),
            Page::Item(item) if !item.editing && item.activity.is_some() => Some(Parent::Activity),
            Page::Item(item) if !item.editing => Some(Parent::Vault),
            _ => None,
        }
    }

    pub(super) fn predictive_back(
        &mut self,
        gesture: predictive::Gesture,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        use predictive::Gesture;
        let reduce = self.preferences.reduced_motion || cx.reduce_motion();
        match gesture {
            Gesture::Start { right } => {
                self.motion.contact = None;
                self.motion.edge = None;
                self.motion.back = None;
                if !reduce
                    && !self.busy
                    && !self.motion.closing
                    && let Some(parent) = self.back_target()
                {
                    self.motion.back = Some(Swipe {
                        right,
                        parent,
                        progress: 0.,
                        settle: None,
                    });
                }
            }
            Gesture::Progress(value) => {
                if let Some(swipe) = &mut self.motion.back
                    && value.is_finite()
                {
                    swipe.progress = value.clamp(0., 1.);
                }
            }
            Gesture::Cancel => {
                if let Some(swipe) = &mut self.motion.back {
                    swipe.release(false);
                }
            }
            Gesture::Commit => {
                if let Some(swipe) = &mut self.motion.back
                    && !reduce
                {
                    swipe.release(true);
                } else {
                    self.motion.back = None;
                    self.handle(Event::Back, window, cx);
                }
            }
        }
        cx.notify();
    }

    pub(super) fn step_back_gesture(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some(mut swipe) = self.motion.back else {
            return;
        };
        if self.back_target() != Some(swipe.parent) {
            self.motion.back = None;
            return;
        }
        if let Some(travel) = swipe.settle {
            let (progress, active) = travel.sample(Instant::now());
            if active {
                swipe.progress = progress;
                self.motion.back = Some(swipe);
                window.request_animation_frame();
            } else {
                self.motion.back = None;
                if travel.to > 0. {
                    self.motion.route = None;
                    self.motion.slide = None;
                    if swipe.parent == Parent::Sheet {
                        self.finish_dismiss(cx);
                    } else {
                        self.handle(Event::Back, window, cx);
                    }
                }
            }
        }
    }

    pub(super) fn back_layers(&self, screen: Div, window: &Window, cx: &mut Context<Self>) -> Div {
        let Some(swipe) = self.motion.back else {
            return screen;
        };
        if swipe.parent == Parent::Sheet || swipe.progress <= 0. {
            return screen;
        }
        let parent = match swipe.parent {
            Parent::Settings => Page::More,
            Parent::Devices => Page::Devices(Box::default()),
            _ => Page::Home,
        };
        let (list, scroll) = match (swipe.parent, &self.page) {
            (Parent::Activity, Page::Item(item)) => {
                let Some((log, scroll)) = &item.activity else {
                    return screen;
                };
                (self.activity_screen(log, cx), scroll)
            }
            (Parent::Settings, _) => (self.more_screen(cx), &self.tab_scroll[2]),
            (Parent::Devices, Page::Pairing { view, .. }) => {
                (self.device_list(view, cx), &self.tab_scroll[1])
            }
            (Parent::Search, _) => {
                let Some(scroll) = &self.unfiltered else {
                    return screen;
                };
                (self.vault_preview(window, true, scroll, cx), scroll)
            }
            _ => {
                let scroll = &self.tab_scroll[0];
                (self.vault_preview(window, false, scroll, cx), scroll)
            }
        };
        let tabs = swipe.parent != Parent::Activity;
        let width = window.viewport_size().width;
        let direction = if swipe.right { -1. } else { 1. };
        let behind = self
            .screen(window, cx)
            .absolute()
            .left(width * (-0.12 * direction * (1. - swipe.progress)))
            .child(if tabs {
                self.header(&parent, cx)
            } else {
                self.back_header("Activity", cx)
            })
            .child(
                div()
                    .id("return-list")
                    .track_scroll(scroll)
                    .flex_1()
                    .min_h_0()
                    .overflow_y_scroll()
                    .px_4()
                    .pb_4()
                    .pt(px(
                        if matches!(swipe.parent, Parent::Vault | Parent::Search) {
                            6.
                        } else {
                            16.
                        },
                    ))
                    .child(list),
            )
            .when(tabs, |d| d.child(self.navigation(&parent, 0., cx)));
        div()
            .size_full()
            .relative()
            .overflow_hidden()
            .child(
                div()
                    .id("back-preview")
                    .aria_hidden()
                    .absolute()
                    .inset_0()
                    .child(behind),
            )
            .child(div().absolute().inset_0().bg(gpui::hsla(
                0.,
                0.,
                0.,
                0.18 * (1. - swipe.progress),
            )))
            .child(
                screen
                    .absolute()
                    .left(width * (direction * swipe.progress))
                    .overflow_hidden()
                    .rounded(px(18. * swipe.progress.min(0.5) * 2.))
                    .shadow_lg(),
            )
            .child(div().absolute().inset_0().occlude())
    }

    // Observe native pans without taking the gesture away from GPUI. Its
    // platform scroll physics own the fling and the content offset.
    pub(super) fn watch_gestures(cx: &Context<Self>) -> impl IntoElement + use<> {
        let view = cx.weak_entity();
        gpui::canvas(
            |_, _, _| (),
            move |_, (), window, _| {
                let release = view.clone();
                window.on_mouse_event(move |_: &gpui::MouseUpEvent, phase, _, cx| {
                    if phase.capture() {
                        let _ = release.update(cx, |this, cx| {
                            if let Some(press) = &mut this.motion.contact {
                                press.release.get_or_insert_with(Instant::now);
                                cx.notify();
                            }
                        });
                    }
                });
                window.on_mouse_event(move |event: &gpui::ScrollWheelEvent, phase, _, cx| {
                    if !phase.capture() {
                        return;
                    }
                    let _ = view.update(cx, |this, cx| {
                        if this.motion.contact.take().is_some() {
                            cx.notify();
                        }
                        if this.has_sheet()
                            || this.preferences.reduced_motion
                            || cx.reduce_motion()
                            || !this.scroll.bounds().contains(&event.position)
                        {
                            return;
                        }
                        let gpui::ScrollDelta::Pixels(delta) = event.delta else {
                            return;
                        };
                        this.keyboard_anchor = None;
                        let limit = this.scroll.max_offset().y;
                        let offset = this.scroll.offset().y;
                        if limit <= px(0.) || (offset < px(0.) && offset > -limit) {
                            return;
                        }
                        let now = Instant::now();
                        let prev = this.motion.edge.map_or(0., |t| t.sample(now).0);
                        let dy = f32::from(delta.y);
                        let distance =
                            if (offset >= px(0.) && dy > 0.) || (offset <= -limit && dy < 0.) {
                                (prev + dy * 0.21).clamp(-22., 22.)
                            } else {
                                0.
                            };
                        this.motion.edge = (distance.abs() > 0.2).then_some(Travel {
                            start: now,
                            from: distance,
                            to: 0.,
                            seconds: 0.29,
                        });
                        if prev != 0. || this.motion.edge.is_some() {
                            cx.notify();
                        }
                    });
                });
            },
        )
        .absolute()
        .inset_0()
    }

    pub(super) fn edge_offset(&mut self, window: &Window) -> f32 {
        let Some(travel) = self.motion.edge else {
            return 0.;
        };
        let (y, active) = travel.sample(Instant::now());
        if active {
            window.request_animation_frame();
        } else {
            self.motion.edge = None;
        }
        y
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_drag_or_dismissal_cannot_activate_a_button() {
        let mut motion = Motion::default();
        assert!(motion.accepts_tap());
        motion.open_sheet(true, Instant::now(), false);
        motion.drag = Some(Pull::new(0., 0.));
        assert!(!motion.accepts_tap());
        motion.drag = None;
        motion.settle(true, false);
        assert!(!motion.accepts_tap());
        motion.open_sheet(false, Instant::now(), false);
        assert!(motion.accepts_tap());
    }

    #[test]
    fn quick_flicks_and_direction_reversal_override_distance() {
        assert!(should_dismiss(22., 600., 720.));
        assert!(!should_dismiss(22., 600., 120.));
        assert!(!should_dismiss(200., 600., -600.));
    }

    #[test]
    fn contact_builds_then_fades_after_release() {
        let start = Instant::now();
        let at = |ms| start + Duration::from_millis(ms);
        let press = Press {
            start,
            bounds: Bounds::default(),
            origin: Point::default(),
            release: Some(at(600)),
        };
        assert!(press.level(at(35)) > 0. && press.level(at(35)) < 1.);
        assert!(press.level(at(599)) > 0.99);
        assert!(press.level(at(690)) < 0.5 && press.level(at(690)) > 0.);
        assert!(press.level(at(830)) < f32::EPSILON);
        assert!(press.extent(at(30)) < press.extent(at(150)));
        assert!(press.extent(at(150)) < press.extent(at(380)));
        assert!((press.extent(at(900)) - 1.).abs() < f32::EPSILON);
    }

    #[test]
    fn travel_eases_out_and_stops() {
        let start = Instant::now();
        let t = Travel {
            start,
            from: 800.,
            to: 0.,
            seconds: 0.32,
        };
        assert_eq!(t.sample(start), (800., true));
        assert_eq!(t.sample(start + Duration::from_millis(160)), (100., true));
        assert_eq!(t.sample(start + Duration::from_millis(330)), (0., false));
    }

    #[test]
    fn short_pulls_return_and_reduced_motion_skips_entry() {
        let mut m = Motion {
            height: 700.,
            ..Motion::default()
        };
        m.open_sheet(true, Instant::now(), true);
        assert!(m.sheet.is_none());
        for offset in [40., 120.] {
            m.drag = Some(Pull::new(0., 0.));
            m.offset = offset;
            m.release(false);
            assert_eq!(m.closing, offset > 116.);
        }
        m.open_sheet(false, Instant::now(), false);
        assert!(!m.closing && m.sheet.is_none());
    }
}
