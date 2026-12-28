//! Transitions retain only layout state. Sealing always drops the visible page immediately.
use super::transfer::Origin;
use super::*;
use gpui::{SpringConfig, SpringState};
use std::{cell::Cell, rc::Rc};

// Critically damped, so nothing overshoots: damping is twice the square root of
// the stiffness. A finger that lets go hands its speed over to the spring.
const PAGE: SpringConfig = gpui::spring(500., 44.72, 1.);
const SHEET: SpringConfig = gpui::spring(420., 40.99, 1.);
const LEAVE: SpringConfig = gpui::spring(700., 52.92, 1.);
const EDGE: SpringConfig = gpui::spring(240., 30.98, 1.);
/// Material's fast spatial spring, for small parts that may overshoot a little.
pub(super) const SNAP: SpringConfig = gpui::spring(800., 33.94, 1.);

/// For parts that travel too far to overshoot.
pub(super) const GLIDE: SpringConfig = gpui::spring(700., 47.6, 1.);

pub(super) fn quick() -> gpui::Motion {
    gpui::Motion::new(Duration::from_millis(150)).with_easing(gpui::ease_in_out)
}

fn seconds(now: Instant, since: Instant) -> f32 {
    now.saturating_duration_since(since).as_secs_f32()
}

#[derive(Clone, Copy)]
struct Spring {
    state: SpringState,
    target: f32,
    time: Instant,
    config: SpringConfig,
}

impl Spring {
    fn new(from: f32, target: f32, config: SpringConfig, now: Instant) -> Self {
        Self {
            state: SpringState {
                position: from,
                velocity: 0.,
            },
            target,
            time: now,
            config,
        }
    }

    /// Moves on to `now` and returns whether the spring is still moving.
    fn advance(&mut self, now: Instant, epsilon: f32) -> bool {
        // Building a new page can take several frames. Do not skip over the
        // part of the movement that nobody has seen.
        let step = seconds(now, self.time).min(1. / 30.);
        self.time = now;
        self.state = self.config.step(self.state, self.target, step);
        let moving = !self.config.is_settled(self.state, self.target, epsilon);
        if !moving {
            self.state = SpringState {
                position: self.target,
                velocity: 0.,
            };
        }
        moving
    }

    fn retarget(&mut self, target: f32, config: SpringConfig, now: Instant) {
        self.target = target;
        self.config = config;
        self.time = now;
    }
}

// Timings of Android's own ripple. Lists wait before they show a touch, so that
// scrolling does not flash the row under the finger.
const TOUCH_DELAY: Duration = Duration::from_millis(100);
const FADE_IN: f32 = 0.075;
const SPREAD: f32 = 0.225;
const FADE_OUT: f32 = 0.15;
const SQUEEZE: f32 = 0.08;
const BOUNCE: f32 = 0.35;

// A pan must stay with GPUI's native fling recognizer. Observe the initial
// contact, then release its highlight on the synthesized tap or first pan.
#[derive(Clone)]
struct Press {
    id: gpui::GlobalElementId,
    origin: Point<gpui::Pixels>,
    start: Instant,
    release: Option<Instant>,
    cancelled: bool,
}

impl Press {
    fn release(&mut self, now: Instant) {
        if self.release.is_none() {
            // A quick tap ends before a list would have shown it.
            self.start = self.start.min(now);
            self.release = Some(now);
        }
    }

    /// Returns whether anything is left to fade out.
    fn cancel(&mut self, now: Instant) -> bool {
        let shown = now > self.start;
        self.release(now);
        self.cancelled = true;
        shown
    }

    /// Whether `element` is the control under the finger.
    fn on(&self, element: &ElementId) -> bool {
        self.id.iter().rev().nth(1) == Some(element)
    }

    fn done(&self, now: Instant) -> bool {
        self.release
            .is_some_and(|up| seconds(now, up) > SPREAD + BOUNCE)
    }

    /// A finger that rests on a button needs no new frames.
    fn moving(&self, now: Instant) -> bool {
        self.release.is_some() || seconds(now, self.start) < SPREAD
    }

    /// Seconds since the finger left, once the touch was shown for `least`.
    fn since_release(&self, now: Instant, least: f32) -> f32 {
        self.release.map_or(0., |up| {
            seconds(now, up.max(self.start + Duration::from_secs_f32(least)))
        })
    }

    fn level(&self, now: Instant) -> f32 {
        let least = if self.cancelled { 0. } else { SPREAD };
        let shown = (seconds(now, self.start) / FADE_IN).min(1.);
        shown * (1. - (self.since_release(now, least) / FADE_OUT).min(1.))
    }

    fn extent(&self, now: Instant) -> f32 {
        let t = (seconds(now, self.start) / SPREAD).min(1.);
        // Close to cubic-bezier(0.4, 0, 0.2, 1).
        1. - (1. - t * t * (3. - 2. * t)).powf(1.8)
    }

    /// How far a button gives way: 1 while held, then back past 0 once.
    fn squeeze(&self, now: Instant) -> f32 {
        let down = (seconds(now, self.start) / SQUEEZE).min(1.);
        let t = (self.since_release(now, SQUEEZE) / BOUNCE).min(1.) - 1.;
        down * (1. - (t * t * (2.5 * t + 1.5) + 1.))
    }

    fn paint(
        &self,
        now: Instant,
        bounds: Bounds<gpui::Pixels>,
        corners: gpui::Corners<gpui::Pixels>,
        window: &mut Window,
    ) {
        let strength = self.level(now);
        if strength <= 0. {
            return;
        }
        let color = gpui::hsla(0., 0., 0.5, 0.18 * strength);
        let extent = self.extent(now);
        if extent >= 1. {
            let mut quad = PaintQuad::new(bounds).background(color);
            quad.corner_radii = corners;
            window.paint_quad(quad);
            return;
        }
        let width = f32::from(bounds.size.width);
        let height = f32::from(bounds.size.height);
        // The disk drifts to the middle while it grows, as on Android.
        let x = f32::from(self.origin.x) + (width * 0.5 - f32::from(self.origin.x)) * extent;
        let y = f32::from(self.origin.y) + (height * 0.5 - f32::from(self.origin.y)) * extent;
        let from = width.max(height) * 0.3;
        let radius = from + ((width * 0.5).hypot(height * 0.5) - from) * extent;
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
                .max(inset(v, corners.top_left))
                .max(inset(height - v, corners.bottom_left));
            let right = (x + half)
                .min(width - inset(v, corners.top_right))
                .min(width - inset(height - v, corners.bottom_right));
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
    // What this page would be behind a page opened from it.
    place: Option<Parent>,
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
        let place = match page {
            Page::Home => Some(Parent::Vault),
            Page::Devices(_) => Some(Parent::Devices),
            Page::More => Some(Parent::Settings),
            Page::Activity(_) => Some(Parent::Activity),
            _ => None,
        };
        Self {
            page: std::mem::discriminant(page),
            place,
            depth,
            tab,
        }
    }
}

/// How a control shows a touch.
#[derive(Clone, Copy)]
pub(super) enum Face {
    /// A highlight spreads over the control.
    Flat,
    /// The background is painted with the highlight, so that it can give way.
    Solid(gpui::Hsla),
    /// The control reads [`Motion::pressed`] and draws the touch itself.
    Custom,
}

/// A finger that slides across a row of segments.
#[derive(Clone, Copy)]
pub(super) struct Choosing {
    row: &'static str,
    x: f32,
    pub(super) index: usize,
}

impl Choosing {
    fn follow(&mut self, distance: f32, width: f32, count: usize) {
        self.x += distance;
        let segment = width / f32::from(u16::try_from(count).unwrap_or(1));
        // The finger may leave the row at either end.
        self.index = (1..count)
            .take_while(|&n| self.x >= segment * f32::from(u16::try_from(n).unwrap_or(1)))
            .count();
    }
}

/// The message at the bottom outlives its text by the time it takes to leave.
struct Toast {
    text: String,
    spring: Spring,
}

#[derive(Default)]
pub(super) struct Motion {
    route: Option<Route>,
    slide: Option<Spring>,
    sheet: Option<Spring>,
    drag: Option<Pull>,
    measured: Rc<Cell<f32>>,
    edge: Option<Spring>,
    back: Option<Swipe>,
    contact: Option<Press>,
    // The previous touch finishes its fade while the next one starts.
    faded: Option<Press>,
    choosing: Option<Choosing>,
    // The last step of a list that keeps moving after the finger left.
    fling: Option<Instant>,
    sheet_scroll: ScrollHandle,
    toast: Option<Toast>,
    undo: Option<Spring>,
    visible: bool,
    closing: bool,
    pub(super) in_place: bool,
    offset: f32,
    height: f32,
}

impl Motion {
    // A control can pass under a stationary finger while a sheet or Back
    // preview is moving. A second pointer must not activate that control.
    pub(super) fn accepts_tap(&self) -> bool {
        !self.closing && self.back.is_none_or(Swipe::arrived) && self.drag.is_none()
    }

    fn touch(
        &mut self,
        mut press: Press,
        list: Option<Bounds<gpui::Pixels>>,
        position: Point<gpui::Pixels>,
    ) {
        if list.is_some_and(|list| list.contains(&position)) {
            press.start += TOUCH_DELAY;
        }
        self.faded = self.contact.replace(press).map(|mut last| {
            last.release(Instant::now());
            last
        });
    }

    pub(super) fn squeeze(&self, element: &ElementId) -> f32 {
        let now = Instant::now();
        [&self.contact, &self.faded]
            .into_iter()
            .flatten()
            .find(|press| press.on(element))
            .map_or(0., |press| press.squeeze(now))
    }

    pub(super) fn pressed(&self, element: &ElementId) -> bool {
        self.squeeze(element) > 0.5
    }

    pub(super) fn choosing(&self, row: &str) -> Option<Choosing> {
        self.choosing.filter(|choosing| choosing.row == row)
    }

    fn open_sheet(&mut self, visible: bool, now: Instant, reduced: bool) {
        if visible != self.visible {
            self.visible = visible;
            self.drag = None;
            self.contact = None;
            self.edge = None;
            self.closing = false;
            self.sheet_scroll = ScrollHandle::default();
            self.measured.set(0.);
            self.offset = 0.;
            self.sheet = (visible && !reduced).then(|| Spring::new(1., 0., SHEET, now));
        }
    }

    /// `speed` is in pixels per second, downwards.
    fn settle(&mut self, close: bool, speed: f32) {
        self.drag = None;
        self.closing = close;
        let height = self.height.max(1.);
        let mut spring = Spring::new(
            (self.offset / height).clamp(0., 1.),
            if close { 1. } else { 0. },
            if close { LEAVE } else { SHEET },
            Instant::now(),
        );
        spring.state.velocity = speed / height;
        self.sheet = Some(spring);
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

    fn release(&mut self) {
        if let Some(drag) = self.drag {
            let speed = if drag.time.elapsed() < Duration::from_millis(85) {
                drag.speed
            } else {
                0.
            };
            self.settle(should_dismiss(self.offset, self.height, speed), speed);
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
            self.motion.settle(false, 0.);
        }
        // A new item has no Back target of its own, but still comes from the vault.
        let parent = self
            .page_parent()
            .or_else(|| matches!(self.page, Page::Item(_)).then_some(Parent::Vault));
        let motion = &mut self.motion;
        if matches!(self.page, Page::Starting) {
            *motion = Motion::default();
        } else if reduced {
            motion.slide = None;
            motion.edge = None;
            motion.contact = None;
            motion.faded = None;
        } else if let Some(previous) = motion.route
            && previous != route
        {
            motion.contact = None;
            motion.faded = None;
            motion.choosing = None;
            motion.edge = None;
            motion.back = None;
            motion.slide = None;
            // Tabs and the editor change in place. Only their content fades.
            motion.in_place = previous.depth == 0 && route.depth == 0
                || previous.page == route.page && previous.place.is_none();
            if route.depth > 0 && previous.place.is_some() && previous.place == parent {
                motion.back = previous.place.map(|parent| Swipe::enter(parent, now));
            } else {
                let forward = (route.depth, route.tab) > (previous.depth, previous.tab);
                let from = if forward { 1. } else { -1. };
                motion.slide = Some(Spring::new(from, 0., LEAVE, now));
            }
        }
        motion.route = Some(route);
        // GPUI does not report a finger that Android takes away from the app.
        if !window.is_window_active() {
            motion.contact = None;
            motion.choosing = None;
        }
        for press in [&mut motion.contact, &mut motion.faded] {
            if press.as_ref().is_some_and(|p| p.done(now)) {
                *press = None;
            }
            if press.as_ref().is_some_and(|p| p.moving(now)) {
                window.request_animation_frame();
            }
        }
        let mut slide = 0.;
        if let Some(spring) = &mut motion.slide {
            if spring.advance(now, 0.005) {
                slide = spring.state.position;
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
        if let Some(mut spring) = motion.sheet {
            let moving = !reduced && spring.advance(now, 0.002);
            let offset = if reduced {
                spring.target
            } else {
                spring.state.position.clamp(0., 1.)
            };
            motion.offset = offset * motion.height;
            motion.sheet = Some(spring);
            // The rest of a closing sheet is below the screen.
            if moving && !(motion.closing && offset >= 0.995) {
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
            self.motion.settle(true, 0.);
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
        Self::on_hold(in_sheet, true, action, cx)
    }

    fn on_hold<F: Fn(&mut Self, &mut Context<Self>) + 'static>(
        in_sheet: bool,
        haptic: bool,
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
                                contact.release(Instant::now());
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
                            if haptic {
                                native::hold_feedback();
                            }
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
        Self::on_hold(false, false, |_, _| {}, cx)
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
        self.contact_on(cx, radii, Face::Flat)
    }

    pub(super) fn contact_on(
        &self,
        cx: &Context<Self>,
        radii: gpui::Corners<f32>,
        style: Face,
    ) -> impl IntoElement + use<> {
        let view = cx.weak_entity();
        let presses = [self.motion.contact.clone(), self.motion.faded.clone()];
        let enabled = !self.preferences.reduced_motion && !cx.reduce_motion();
        let list = (!self.has_sheet()).then(|| self.scroll.bounds());
        gpui::canvas(
            |bounds, window, _| window.insert_hitbox(bounds, gpui::HitboxBehavior::Normal),
            move |bounds, hit, window, _| {
                let id = window.with_global_id("contact".into(), |id, _| id.clone());
                let now = Instant::now();
                let press = presses.iter().flatten().find(|press| press.id == id);
                let corners = radii.map(|r| window.rem_size() * *r);
                let mut face = bounds;
                if let Face::Solid(color) = style {
                    let give = press.map_or(0., |press| press.squeeze(now));
                    face = bounds.extend(gpui::Edges {
                        top: px(-2. * give),
                        bottom: px(-2. * give),
                        left: px(-4. * give),
                        right: px(-4. * give),
                    });
                    let mut quad = PaintQuad::new(face).background(color);
                    quad.corner_radii = corners;
                    window.paint_quad(quad);
                }
                if let Some(press) = press
                    && !matches!(style, Face::Custom)
                {
                    press.paint(now, face, corners, window);
                }
                window.on_mouse_event(move |event: &gpui::TouchDragEvent, phase, window, cx| {
                    if enabled
                        && phase.bubble()
                        && event.phase == gpui::TouchPhase::Started
                        && bounds.contains(&event.position)
                        && hit.is_hovered_at(event.position, window)
                        && !window.default_prevented()
                    {
                        let press = Press {
                            id: id.clone(),
                            origin: event.position - bounds.origin,
                            start: Instant::now(),
                            release: None,
                            cancelled: false,
                        };
                        let _ = view.update(cx, |this, cx| {
                            this.last_input = press.start;
                            this.motion.touch(press, list, event.position);
                            cx.notify();
                        });
                        cx.stop_propagation();
                    }
                });
            },
        )
        .absolute()
        .inset_0()
        .size_full()
    }

    /// Lets a finger slide across a row of segments and choose where it stops.
    /// GPUI reports a sideways pan as a scroll, so the page still scrolls when
    /// the finger moves up or down.
    pub(super) fn choose_by_sliding<
        F: Fn(&mut Self, usize, &mut Window, &mut Context<Self>) + 'static,
    >(
        row: &'static str,
        count: usize,
        selected: usize,
        select: F,
        cx: &Context<Self>,
    ) -> impl IntoElement + use<F> {
        let view = cx.weak_entity();
        let select = Rc::new(select);
        gpui::canvas(
            |bounds, window, _| window.insert_hitbox(bounds, gpui::HitboxBehavior::Normal),
            move |bounds, hit, window, _| {
                let select = select.clone();
                window.on_mouse_event(move |event: &gpui::ScrollWheelEvent, phase, window, cx| {
                    let gpui::ScrollDelta::Pixels(delta) = event.delta else {
                        return;
                    };
                    if !phase.bubble() {
                        return;
                    }
                    let starts = event.touch_phase == gpui::TouchPhase::Started
                        && delta.x != px(0.)
                        && hit.is_hovered_at(event.position, window);
                    let handled = view.update(cx, |this, cx| {
                        if starts
                            && !this.busy
                            && this.motion.accepts_tap()
                            && this.epoch == EPOCH.load(Ordering::Acquire)
                        {
                            this.motion.choosing = Some(Choosing {
                                row,
                                x: f32::from(event.position.x - bounds.left()),
                                index: selected,
                            });
                        }
                        let Some(mut choosing) = this.motion.choosing(row) else {
                            return false;
                        };
                        choosing.follow(f32::from(delta.x), f32::from(bounds.size.width), count);
                        this.motion.choosing = match event.touch_phase {
                            gpui::TouchPhase::Started | gpui::TouchPhase::Moved => Some(choosing),
                            gpui::TouchPhase::Ended | gpui::TouchPhase::Cancelled => None,
                        };
                        if event.touch_phase == gpui::TouchPhase::Ended
                            && choosing.index != selected
                        {
                            select(this, choosing.index, window, cx);
                        }
                        this.last_input = Instant::now();
                        cx.notify();
                        true
                    });
                    if handled.unwrap_or(false) {
                        cx.stop_propagation();
                    }
                });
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
                            gpui::TouchPhase::Ended => m.release(),
                            gpui::TouchPhase::Cancelled if m.drag.is_some() => {
                                m.settle(false, 0.);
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
            .map_or(self.motion.offset, |b| self.motion.height * b.progress());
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
                    this.motion.release();
                    cx.notify();
                }),
            )
            .on_mouse_up_out(
                MouseButton::Left,
                cx.listener(|this, _, _, cx| {
                    if this.motion.drag.is_some() {
                        this.motion.release();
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
                    .track_scroll(&self.motion.sheet_scroll)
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

// While a finger holds Back the page only lifts off its place, as in Android's
// own apps. Letting go sends it the rest of the way.
const PEEK: f32 = 56.;

/// How far a page or sheet of this size has moved, from 0 to 1.
fn peek(progress: f32, size: f32) -> f32 {
    // Android's standard decelerate curve, cubic-bezier(0, 0, 0, 1).
    let eased = 3. * progress.powf(2. / 3.) - 2. * progress;
    eased * PEEK / size.max(2. * PEEK)
}

/// The page on top, on its way in or out, by gesture or by button. `progress`
/// is how much of the page behind it can be seen.
#[derive(Clone, Copy)]
struct Swipe {
    parent: Parent,
    spring: Spring,
    held: bool,
}

impl Swipe {
    fn enter(parent: Parent, now: Instant) -> Self {
        Self {
            parent,
            spring: Spring::new(1., 0., PAGE, now),
            held: false,
        }
    }

    fn leave(parent: Parent, now: Instant) -> Self {
        Self {
            parent,
            spring: Spring::new(0., 1., PAGE, now),
            held: false,
        }
    }

    fn progress(self) -> f32 {
        self.spring.state.position.clamp(0., 1.)
    }

    /// An opening page takes taps once it is almost in place.
    fn arrived(self) -> bool {
        !self.held && self.spring.target == 0. && self.progress() < 0.08
    }

    fn follow(&mut self, progress: f32, now: Instant) {
        let elapsed = seconds(now, self.spring.time);
        let state = &mut self.spring.state;
        if elapsed >= 0.003 {
            let speed = (progress - state.position) / elapsed;
            state.velocity = 0.35 * state.velocity + 0.65 * speed;
            self.spring.time = now;
        }
        state.position = progress;
    }

    fn release(&mut self, commit: bool, now: Instant) {
        self.held = false;
        if seconds(now, self.spring.time) > 0.085 {
            self.spring.state.velocity = 0.;
        }
        let target = if commit { 1. } else { 0. };
        self.spring.retarget(target, PAGE, now);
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
        self.page_parent()
    }

    fn page_parent(&self) -> Option<Parent> {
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

    /// Starts to leave the page, with the previous one moving in behind it.
    /// Returns whether Back is taken care of.
    pub(super) fn slide_back(&mut self, cx: &mut Context<Self>) -> bool {
        if self.preferences.reduced_motion || cx.reduce_motion() {
            return false;
        }
        let now = Instant::now();
        let parent = self.page_parent();
        if let Some(swipe) = &mut self.motion.back {
            if swipe.spring.target > 0. && !swipe.held {
                return true;
            }
            if parent == Some(swipe.parent) {
                swipe.release(true, now);
                cx.notify();
                return true;
            }
            self.motion.back = None;
        }
        if self.motion.route.is_none_or(|route| route.depth == 0) {
            return false;
        }
        self.motion.back = parent.map(|parent| Swipe::leave(parent, now));
        self.motion.contact = None;
        self.motion.slide = None;
        self.motion.edge = None;
        self.motion.back.is_some()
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
            Gesture::Start => {
                self.motion.contact = None;
                self.motion.edge = None;
                self.motion.back = None;
                if !reduce
                    && !self.busy
                    && !self.motion.closing
                    && let Some(parent) = self.back_target()
                {
                    let mut swipe = Swipe::leave(parent, Instant::now());
                    swipe.held = true;
                    self.motion.back = Some(swipe);
                }
            }
            Gesture::Progress(value) => {
                if let Some(swipe) = &mut self.motion.back {
                    let size = if swipe.parent == Parent::Sheet {
                        self.motion.height
                    } else {
                        f32::from(window.viewport_size().width)
                    };
                    swipe.follow(peek(value, size), Instant::now());
                }
            }
            Gesture::Cancel => {
                if let Some(swipe) = &mut self.motion.back {
                    swipe.release(false, Instant::now());
                }
            }
            Gesture::Commit => {
                if let Some(swipe) = &mut self.motion.back
                    && !reduce
                {
                    swipe.release(true, Instant::now());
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
        let leaving = swipe.held || swipe.spring.target > 0.;
        if leaving && self.back_target() != Some(swipe.parent) {
            self.motion.back = None;
            return;
        }
        if swipe.held {
            return;
        }
        let moving = swipe.spring.advance(Instant::now(), 0.001);
        // Nobody can see the last pixels of a page that leaves, and waiting for
        // them would keep the one behind it from taking taps.
        if moving && !(leaving && swipe.progress() >= 0.99) {
            self.motion.back = Some(swipe);
            window.request_animation_frame();
            return;
        }
        self.motion.back = None;
        if leaving {
            self.motion.route = None;
            self.motion.slide = None;
            if swipe.parent == Parent::Sheet {
                self.finish_dismiss(cx);
            } else if !self.busy {
                self.go_back(window, cx);
            }
        }
    }

    pub(super) fn back_layers(&self, screen: Div, window: &Window, cx: &mut Context<Self>) -> Div {
        let Some(swipe) = self.motion.back else {
            return screen;
        };
        let progress = swipe.progress();
        if swipe.parent == Parent::Sheet || progress <= 0. {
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
        let behind = self
            .screen(window, cx)
            .absolute()
            .left(width * (-0.25 * (1. - progress)))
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
                    .restrict_scroll_to_axis()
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
            .child(
                div()
                    .absolute()
                    .inset_0()
                    .bg(gpui::hsla(0., 0., 0., 0.16 * (1. - progress))),
            )
            .child(
                screen
                    .absolute()
                    .left(width * progress)
                    .overflow_hidden()
                    .rounded(px(28. * (progress * 8.).min(1.)))
                    .shadow_lg()
                    .occlude(),
            )
            .when(!swipe.arrived(), |d| {
                d.child(div().absolute().inset_0().occlude())
            })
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
                                press.release(Instant::now());
                                cx.notify();
                            }
                        });
                    }
                });
                window.on_mouse_event(move |event: &gpui::ScrollWheelEvent, phase, window, cx| {
                    if !phase.capture() {
                        return;
                    }
                    let spent = view.update(cx, |this, cx| this.scrolled(event, cx));
                    if spent.unwrap_or(false) {
                        stop_fling(window, cx);
                    }
                });
            },
        )
        .absolute()
        .inset_0()
    }

    /// Follows a scroll and returns whether a fling has nowhere left to go.
    fn scrolled(&mut self, event: &gpui::ScrollWheelEvent, cx: &mut Context<Self>) -> bool {
        let now = Instant::now();
        if let Some(mut press) = self.motion.contact.take() {
            if press.release.is_some() || press.cancel(now) {
                self.motion.faded = Some(press);
            }
            cx.notify();
        }
        let fling = self.motion.fling_step(event.touch_phase, now);
        let gpui::ScrollDelta::Pixels(delta) = event.delta else {
            return false;
        };
        let in_sheet = self.has_sheet();
        let list = if in_sheet {
            &self.motion.sheet_scroll
        } else {
            &self.scroll
        };
        if !list.bounds().contains(&event.position) {
            return false;
        }
        let limit = list.max_offset().y;
        if limit <= px(0.) {
            // Some sheets hold a list of their own.
            return fling.is_some() && !in_sheet;
        }
        let offset = list.offset().y;
        let dy = f32::from(delta.y);
        let past_end = offset >= px(0.) && dy > 0. || offset <= -limit && dy < 0.;
        if !in_sheet {
            self.keyboard_anchor = None;
            if past_end && !self.preferences.reduced_motion && !cx.reduce_motion() {
                match fling {
                    Some(step) => self.motion.bounce(dy / step, now),
                    None => self.motion.stretch(dy, now),
                }
                cx.notify();
            }
        }
        fling.is_some() && (past_end || dy == 0.)
    }

    pub(super) fn edge_offset(&mut self, window: &Window) -> f32 {
        let Some(spring) = &mut self.motion.edge else {
            return 0.;
        };
        let moving = spring.advance(Instant::now(), 0.2);
        let offset = spring.state.position;
        if moving {
            window.request_animation_frame();
        } else {
            self.motion.edge = None;
        }
        offset
    }

    /// The message to show and how far it is from its place, from 0 to 1.
    pub(super) fn toast(&mut self, window: &Window, cx: &App) -> Option<(String, f32)> {
        let shown = self.notice.as_ref().map(|(text, _)| text);
        if self.preferences.reduced_motion || cx.reduce_motion() {
            self.motion.toast = None;
            return shown.map(|text| (text.clone(), 0.));
        }
        let now = Instant::now();
        let target = if shown.is_some() { 0. } else { 1. };
        if let Some(text) = shown {
            let toast = self.motion.toast.get_or_insert_with(|| Toast {
                text: String::new(),
                spring: Spring::new(1., 0., LEAVE, now),
            });
            if toast.text != *text {
                toast.text.clone_from(text);
            }
        }
        let toast = self.motion.toast.as_mut()?;
        if toast.spring.target.to_bits() != f32::to_bits(target) {
            toast.spring.retarget(target, LEAVE, now);
        }
        if toast.spring.advance(now, 0.005) {
            window.request_animation_frame();
        } else if target > 0. {
            self.motion.toast = None;
            return None;
        }
        let away = toast.spring.state.position.clamp(0., 1.);
        Some((toast.text.clone(), away))
    }

    /// How much of the Undo bar has opened, from 0 to 1.
    pub(super) fn undo_space(&mut self, shown: bool, window: &Window, cx: &App) -> f32 {
        let target = if shown { 1. } else { 0. };
        if self.preferences.reduced_motion || cx.reduce_motion() {
            self.motion.undo = None;
            return target;
        }
        let now = Instant::now();
        if shown && self.motion.undo.is_none() {
            self.motion.undo = Some(Spring::new(0., 1., LEAVE, now));
        }
        let Some(spring) = &mut self.motion.undo else {
            return 0.;
        };
        if spring.target.to_bits() != f32::to_bits(target) {
            spring.retarget(target, LEAVE, now);
        }
        let moving = spring.advance(now, 0.005);
        let space = spring.state.position.clamp(0., 1.);
        if moving {
            window.request_animation_frame();
        } else if !shown {
            self.motion.undo = None;
        }
        space
    }
}

// GPUI lets a fling run on after its list has reached the end, and gives the next
// tap to that fling. Android stops it there. GPUI only stops a fling for a new
// touch, so send one that is outside the window and never becomes a tap.
fn stop_fling(window: &mut Window, cx: &mut App) {
    window.defer(cx, |window, cx| {
        for phase in [gpui::TouchPhase::Started, gpui::TouchPhase::Cancelled] {
            let touch = gpui::TouchEvent {
                id: gpui::TouchId(u64::MAX),
                phase,
                position: point(px(-1000.), px(-1000.)),
                ..Default::default()
            };
            window.dispatch_event(gpui::PlatformInput::Touch(touch), cx);
        }
    });
}

impl Motion {
    /// Returns the seconds since the last step while a list moves on its own.
    fn fling_step(&mut self, phase: gpui::TouchPhase, now: Instant) -> Option<f32> {
        let last = self.fling;
        self.fling = match phase {
            gpui::TouchPhase::Ended => Some(now),
            gpui::TouchPhase::Moved => last.map(|_| now),
            gpui::TouchPhase::Started | gpui::TouchPhase::Cancelled => None,
        };
        last.filter(|_| phase == gpui::TouchPhase::Moved)
            .map(|last| seconds(now, last).clamp(0.004, 0.05))
    }

    /// A list that flies into its end gives way once.
    fn bounce(&mut self, speed: f32, now: Instant) {
        let spring = self
            .edge
            .get_or_insert_with(|| Spring::new(0., 0., EDGE, now));
        spring.state.velocity = (speed * 0.35).clamp(-1000., 1000.);
    }

    // The list gives less the further it is pulled, then springs back.
    fn stretch(&mut self, distance: f32, now: Instant) {
        const LIMIT: f32 = 44.;
        let spring = self
            .edge
            .get_or_insert_with(|| Spring::new(0., 0., EDGE, now));
        let position = spring.state.position;
        let room = (1. - position.abs() / LIMIT).max(0.);
        let pulled = position + distance * 0.42 * room;
        spring.state.position = pulled.clamp(-LIMIT, LIMIT);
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
        motion.settle(true, 0.);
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

    fn at(start: Instant, ms: u64) -> Instant {
        start + Duration::from_millis(ms)
    }

    fn press(start: Instant) -> Press {
        Press {
            id: gpui::GlobalElementId::default(),
            origin: Point::default(),
            start,
            release: None,
            cancelled: false,
        }
    }

    #[test]
    fn a_touch_spreads_then_fades_after_release() {
        let start = Instant::now();
        let mut press = press(start);
        assert!(press.level(at(start, 35)) < 1.);
        assert!(press.extent(at(start, 30)) < press.extent(at(start, 150)));
        assert!((press.extent(at(start, 230)) - 1.).abs() < f32::EPSILON);
        press.release(at(start, 600));
        assert!(press.level(at(start, 599)) > 0.99);
        assert!(press.level(at(start, 700)) < 0.5);
        assert!(press.level(at(start, 760)) < f32::EPSILON);
        assert!(!press.done(at(start, 760)) && press.done(at(start, 1200)));
    }

    #[test]
    fn a_held_button_stays_pressed_without_drawing_frames() {
        let start = Instant::now();
        let mut press = press(start);
        assert!(press.moving(at(start, 100)));
        let later = at(start, 60_000);
        assert!(!press.moving(later) && !press.done(later));
        assert!((press.level(later) - 1.).abs() < f32::EPSILON);
        assert!((press.squeeze(later) - 1.).abs() < f32::EPSILON);
        press.release(later);
        assert!(press.moving(later) && press.done(at(later, 600)));
    }

    #[test]
    fn a_held_back_gesture_only_lifts_the_page() {
        assert!(peek(0., 400.).abs() < f32::EPSILON);
        assert!((peek(1., 400.) * 400. - PEEK).abs() < 0.01);
        // Most of the way is behind it early on, and it never turns around.
        assert!(peek(0.3, 400.) > 0.7 * peek(1., 400.));
        let steps = (0..=100u8).map(|n| peek(f32::from(n) / 100., 400.));
        assert!(steps.is_sorted());
    }

    #[test]
    fn a_finger_slides_from_segment_to_segment() {
        let mut choosing = Choosing {
            row: "theme",
            x: 20.,
            index: 0,
        };
        for (distance, index) in [(70., 0), (20., 1), (100., 2), (500., 2), (-900., 0)] {
            choosing.follow(distance, 300., 3);
            assert_eq!(choosing.index, index);
        }
    }

    #[test]
    fn a_list_shows_a_tap_but_not_a_scroll() {
        let now = Instant::now();
        let waiting = || press(now + TOUCH_DELAY);
        assert!(waiting().level(at(now, 90)) < f32::EPSILON);
        // The finger was up before the delay ran out, so it shows at once.
        let mut tap = waiting();
        tap.release(at(now, 60));
        assert!(tap.level(at(now, 140)) > 0.99);
        assert!(!waiting().cancel(at(now, 60)));
        let mut late = waiting();
        assert!(late.cancel(at(now, 200)));
        assert!(late.level(at(now, 360)) < f32::EPSILON);
    }

    #[test]
    fn a_button_gives_way_and_bounces_back_once() {
        let start = Instant::now();
        let mut press = press(start);
        press.release(at(start, 100));
        assert!((press.squeeze(at(start, 90)) - 1.).abs() < 0.001);
        assert!(press.squeeze(at(start, 330)) < 0.);
        assert!(press.squeeze(at(start, 460)).abs() < 0.001);
    }

    #[test]
    fn springs_arrive_without_overshoot_and_keep_their_speed() {
        let run = |speed: f32| {
            let mut now = Instant::now();
            let mut spring = Spring::new(1., 0., PAGE, now);
            spring.state.velocity = speed;
            let mut frames = 0;
            loop {
                now += Duration::from_millis(8);
                frames += 1;
                let moving = spring.advance(now, 0.001);
                assert!(spring.state.position >= 0.);
                if !moving {
                    return frames;
                }
            }
        };
        assert!(run(0.) < 65);
        assert!(run(-6.) < run(0.));
    }

    #[test]
    fn a_slow_first_frame_does_not_skip_the_movement() {
        let now = Instant::now();
        let mut spring = Spring::new(1., 0., PAGE, now);
        assert!(spring.advance(at(now, 400), 0.001));
        assert!(spring.state.position > 0.75);
    }

    #[test]
    fn a_page_can_turn_around_and_takes_taps_when_it_is_nearly_there() {
        let mut now = Instant::now();
        let mut swipe = Swipe::enter(Parent::Vault, now);
        assert!(!swipe.arrived());
        for _ in 0..8 {
            now += Duration::from_millis(8);
            swipe.spring.advance(now, 0.001);
        }
        let before = swipe.progress();
        swipe.release(true, now);
        now += Duration::from_millis(8);
        swipe.spring.advance(now, 0.001);
        // It still moves in for a moment instead of jumping the other way.
        assert!((swipe.progress() - before).abs() < 0.08);
        assert!(!swipe.arrived());
        swipe.release(false, now);
        for _ in 0..60 {
            now += Duration::from_millis(8);
            swipe.spring.advance(now, 0.001);
        }
        assert!(swipe.arrived());
    }

    #[test]
    fn a_fling_is_told_apart_from_a_finger() {
        use gpui::TouchPhase::{Cancelled, Ended, Moved, Started};
        let now = Instant::now();
        let mut motion = Motion::default();
        for phase in [Started, Moved, Ended] {
            assert!(motion.fling_step(phase, now).is_none());
        }
        let step = motion.fling_step(Moved, at(now, 10)).unwrap();
        assert!((step - 0.01).abs() < 0.001);
        assert!(motion.fling_step(Moved, at(now, 20)).is_some());
        assert!(motion.fling_step(Cancelled, at(now, 30)).is_none());
        assert!(motion.fling_step(Moved, at(now, 40)).is_none());
    }

    #[test]
    fn a_list_bounces_off_its_end_once() {
        let mut now = Instant::now();
        let mut motion = Motion::default();
        motion.bounce(-4000., now);
        let mut spring = motion.edge.unwrap();
        let mut furthest = 0_f32;
        while spring.advance(now, 0.2) {
            now += Duration::from_millis(8);
            assert!(spring.state.position <= 0.);
            furthest = furthest.min(spring.state.position);
        }
        assert!((-30. ..-10.).contains(&furthest));
    }

    #[test]
    fn the_end_of_a_list_gives_less_the_further_it_is_pulled() {
        let now = Instant::now();
        let mut motion = Motion::default();
        let mut pull = || {
            let before = motion.edge.map_or(0., |s| s.state.position);
            motion.stretch(20., now);
            motion.edge.unwrap().state.position - before
        };
        let first = pull();
        assert!(pull() < first && pull() > 0.);
        for _ in 0..50 {
            pull();
        }
        assert!(motion.edge.unwrap().state.position <= 44.);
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
            m.release();
            assert_eq!(m.closing, offset > 116.);
        }
        m.open_sheet(false, Instant::now(), false);
        assert!(!m.closing && m.sheet.is_none());
    }
}
