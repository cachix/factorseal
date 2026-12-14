//! Mobile GPUI front end. Call the same typed requests as the platform bridges,
//! without serializing secrets through Kotlin or Swift.
#![cfg_attr(not(any(target_os = "ios", target_os = "android")), allow(dead_code))]
use crate::api::{
    self, Access, Code, Draft, ErrorCode, Factor, Field, FieldType, Format, ImportComparison,
    ImportItem, ImportValue, Item, Kind, Lease, Request, Response, Scan, Secret, Section, Status,
    Summary, SyncView, TransferKey, VaultState,
};
use gpui::Focusable as _;
use gpui::{
    AnyElement, App, Bounds, Div, ElementId, Entity, FontWeight, Global, Hsla, MouseButton,
    PaintQuad, Point, Role, ScrollHandle, SharedString, Stateful, Toggled, Window,
    WindowAppearance, WindowOptions, div, point, prelude::*, px, rgb, size, svg,
};
use item::ItemPage;
use secret_input::SecretInputState;
use std::{
    collections::HashMap,
    sync::{
        Mutex,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};
use transfer::Transfer;
use zeroize::Zeroizing;

mod access;
mod activity;
mod autofill;
mod color;
mod controls;
mod devices;
mod generator;
mod home;
mod input_style;
mod item;
mod motion;
mod predictive;
#[allow(dead_code)]
#[path = "../../../../platform/gpui/secret_input.rs"]
mod secret_input;
mod transfer;
#[path = "../../../../platform/gpui/unlock_animation.rs"]
mod unlock_animation;
use unlock_animation::UnsealMotion;

#[cfg(target_os = "android")]
use crate::gpui_android as native;
#[cfg(target_os = "ios")]
use crate::gpui_ios as native;
#[cfg(not(any(target_os = "ios", target_os = "android")))]
mod native {
    pub fn clear_clipboard() {}
    pub fn copy(_: &str) -> bool {
        false
    }
    pub fn open_website(_: &str) -> bool {
        false
    }
    pub fn scan() {}
    pub fn pick_file() {}
    pub fn save_file(_: &str, _: &[u8]) -> bool {
        false
    }
}

#[cfg(target_os = "android")]
pub(crate) use color::{SYSTEM_COLORS, system_colors};

#[derive(Clone, Copy, PartialEq)]
struct Colors {
    bg: Hsla,
    fg: Hsla,
    muted: Hsla,
    panel: Hsla,
    line: Hsla,
    red: Hsla,
    green: Hsla,
}
impl Global for Colors {}

fn expired(lease: Lease, idle: Duration, open: Duration, absolute: Option<u64>, now: u64) -> bool {
    idle.as_secs() >= lease.idle_seconds
        || open.as_secs() >= lease.maximum_seconds
        || absolute.is_some_and(|deadline| now >= deadline)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Menu {
    New,
    Timer(access::Timer),
    Item,
    Format,
}

enum Page {
    Starting,
    Access,
    Autofill,
    Home,
    Item(Box<ItemPage>),
    More,
    Settings(access::Pane),
    Devices(Box<SyncView>),
    Activity(activity::Log),
    Transfer(Box<Transfer>),
}
enum Event {
    Foreground,
    Lock,
    Scan(Scan),
    File(Zeroizing<Vec<u8>>),
    Back,
    Predictive(predictive::Gesture),
    Keyboard(f32),
}
static EVENTS: Mutex<Option<async_channel::Sender<(u64, Event)>>> = Mutex::new(None);
static EPOCH: AtomicU64 = AtomicU64::new(1);
static LOCKED_FRAME: AtomicU64 = AtomicU64::new(0);
fn post(event: Event) {
    if let Some(tx) = EVENTS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .as_ref()
    {
        let _ = tx.try_send((EPOCH.load(Ordering::Acquire), event));
    }
}
pub(crate) fn scanned(result: Scan) {
    post(Event::Scan(result));
}
pub(crate) fn file_picked(bytes: Vec<u8>) {
    post(Event::File(Zeroizing::new(bytes)));
}
pub(crate) fn keyboard_inset(bottom: f32) {
    post(Event::Keyboard(bottom));
}
pub(crate) fn back() {
    post(Event::Back);
}
#[cfg_attr(not(target_os = "android"), allow(unused_imports))]
pub(crate) use predictive::Gesture as BackGesture;
/// Android 14 predictive back. Returns whether a gesture was live, see [`predictive::gesture`].
#[cfg_attr(not(target_os = "android"), allow(dead_code))]
pub(crate) fn back_gesture(gesture: BackGesture) -> bool {
    predictive::gesture(gesture)
}
// A native window can become visible before GPUI has opened its event channel.
// Consume the offer once, even if the user cancels the system prompt.
static PROMPT_EPOCH: AtomicU64 = AtomicU64::new(0);
pub(crate) fn foreground() {
    PROMPT_EPOCH.store(EPOCH.load(Ordering::Acquire), Ordering::Release);
    post(Event::Foreground);
}
pub(crate) fn lock() {
    EPOCH.fetch_add(1, Ordering::AcqRel);
    crate::seal();
    native::clear_clipboard();
    post(Event::Lock);
}
pub(crate) fn locked_frame_ready() -> bool {
    LOCKED_FRAME.load(Ordering::Acquire) == EPOCH.load(Ordering::Acquire)
}

#[cfg(target_os = "android")]
use native::finish_autofill;
#[cfg(not(target_os = "android"))]
fn finish_autofill(_: Option<&str>, _: Option<&str>) {}

#[derive(Default)]
#[allow(clippy::struct_excessive_bools, reason = "Independent user settings.")]
struct Preferences {
    dark: Option<bool>,
    system_colors: bool,
    reduced_motion: bool,
    automatic_biometrics: bool,
    #[cfg(target_os = "android")]
    offer_autofill: bool,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum UnlockStep {
    Choose,
    Password,
}

struct Mobile {
    directory: String,
    platform: api::Platform,
    page: Page,
    autofill: Option<autofill::Autofill>,
    colors: Colors,
    inputs: HashMap<String, Entity<SecretInputState>>,
    items: Vec<Summary>,
    quick: Option<Item>,
    menu: Option<Menu>,
    home_offset: usize,
    setup_mode: Option<usize>,
    motion: motion::Motion,
    unseal_motion: Option<UnsealMotion>,
    password_visible: bool,
    unlock_step: UnlockStep,
    pairing_input: bool,
    device_name: String,
    preferences: Preferences,
    generator: factorseal::personal::generator::Options,
    generated: Option<generator::Preview>,
    slider: Option<(generator::Measure, usize)>,
    undo_delete: Option<Instant>,
    status: Option<Status>,
    lease: Lease,
    busy: bool,
    notice: Option<(String, Instant)>,
    epoch: u64,
    last_input: Instant,
    opened: Instant,
    last_touch: Instant,
    active_lease: Lease,
    save_attempt: Option<Instant>,
    resume_item: Option<String>,
    last_exchange: Option<u64>,
    sync_poll: Instant,
    scroll: ScrollHandle,
    page_id: std::mem::Discriminant<Page>,
    tab_scroll: [ScrollHandle; 3],
    viewport_height: gpui::Pixels,
    keyboard: gpui::Pixels,
    keyboard_anchor: Option<gpui::Pixels>,
}

const FONTS: [&[u8]; 3] = [
    include_bytes!("../../../../assets/fonts/ibm-plex-mono/IBMPlexMono-Regular.ttf"),
    include_bytes!("../../../../assets/fonts/ibm-plex-sans/IBMPlexSans-Regular.ttf"),
    include_bytes!("../../../../assets/fonts/ibm-plex-sans/IBMPlexSans-SemiBold.ttf"),
];

fn register_fonts(cx: &mut App) {
    if cx.try_global::<Colors>().is_none() {
        let _ = cx
            .text_system()
            .add_fonts(FONTS.map(std::borrow::Cow::Borrowed).to_vec());
    }
}

pub(crate) fn launch(
    cx: &mut App,
    directory: String,
    platform: api::Platform,
    request: Option<Zeroizing<String>>,
) {
    let standard = Lease {
        idle_seconds: 300,
        maximum_seconds: 28_800,
    };
    let autofill = if let Some(json) = request {
        let Some(form) = autofill::Autofill::parse(&json) else {
            finish_autofill(None, None);
            return;
        };
        Some(form)
    } else {
        None
    };
    register_fonts(cx);
    let (tx, rx) = async_channel::unbounded();
    *EVENTS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(tx);
    cx.open_window(WindowOptions::default(), move |window, cx| {
        cx.new(|cx| {
            let now = Instant::now();
            let mut app = Mobile {
                colors: Colors::new(false),
                directory,
                platform,
                page: Page::Starting,
                autofill,
                inputs: HashMap::new(),
                items: Vec::new(),
                quick: None,
                menu: None,
                home_offset: 0,
                setup_mode: None,
                motion: motion::Motion::default(),
                unseal_motion: None,
                password_visible: false,
                unlock_step: UnlockStep::Choose,
                pairing_input: false,
                device_name: String::new(),
                preferences: Preferences::default(),
                generator: factorseal::personal::generator::Options::default(),
                generated: None,
                slider: None,
                undo_delete: None,
                status: None,
                lease: standard,
                busy: false,
                notice: None,
                epoch: EPOCH.load(Ordering::Acquire),
                last_input: now,
                opened: now,
                last_touch: now,
                save_attempt: None,
                resume_item: None,
                last_exchange: None,
                sync_poll: now,
                active_lease: standard,
                scroll: ScrollHandle::new(),
                page_id: std::mem::discriminant(&Page::Starting),
                tab_scroll: Default::default(),
                viewport_height: px(0.),
                keyboard: px(0.),
                keyboard_anchor: None,
            };
            app.load_settings();
            if app.autofill.is_some() {
                app.lease = Lease {
                    idle_seconds: 60,
                    maximum_seconds: 60,
                };
            }
            app.start(cx);
            cx.spawn_in(window, async move |this, cx| {
                while let Ok((epoch, event)) = rx.recv().await {
                    if this
                        .update_in(cx, |this, window, cx| {
                            if epoch == EPOCH.load(Ordering::Acquire) {
                                this.handle(event, window, cx);
                            }
                        })
                        .is_err()
                    {
                        break;
                    }
                }
            })
            .detach();
            cx.spawn(async move |this, cx| {
                loop {
                    cx.background_executor().timer(Duration::from_secs(1)).await;
                    if this.update(cx, Mobile::tick).is_err() {
                        break;
                    }
                }
            })
            .detach();
            app
        })
    })
    .expect("open the mobile vault");
}

impl Mobile {
    fn handle(&mut self, event: Event, window: &mut Window, cx: &mut Context<Self>) {
        match event {
            Event::Keyboard(bottom) => self.move_keyboard(px(bottom.max(0.))),
            Event::Lock => self.reset(cx),
            Event::Foreground => self.offer_biometrics(cx),
            Event::Scan(Scan::Pairing { ticket }) if matches!(self.page, Page::Devices(_)) => {
                self.join_scan(ticket.0, cx);
            }
            Event::Scan(Scan::OneTimePassword { value, .. })
                if matches!(self.page, Page::Item(_)) =>
            {
                self.item_scan(value.0, window, cx);
            }
            Event::Scan(Scan::Nothing) => {}
            Event::Scan(_) => self.message("This code is for a different action."),
            Event::File(bytes) if matches!(self.page, Page::Transfer(_)) => {
                self.transfer_file(bytes, cx);
            }
            Event::File(_) => {}
            Event::Predictive(gesture) => {
                if let Some(gesture) = predictive::deliver(gesture) {
                    self.predictive_back(gesture, window, cx);
                }
            }
            Event::Back if self.busy => {}
            Event::Back if self.has_sheet() => self.dismiss_sheet(cx),
            Event::Back => match self.page {
                Page::Activity(_) | Page::Settings(_) => self.page = Page::More,
                Page::Autofill => self.autofill_back(cx),
                Page::Item(_) => self.item_back(cx),
                Page::Transfer(_) => self.transfer_back(cx),
                Page::Access
                    if self.setup_mode.is_some() || self.unlock_step == UnlockStep::Password =>
                {
                    self.choose_method(window, cx);
                }
                Page::Starting | Page::Access => {}
                Page::Home => lock(),
                _ => self.return_to_vault(cx),
            },
        }
        cx.notify();
    }
    fn reset(&mut self, cx: &mut Context<Self>) {
        // Retain only the opaque ID. The next session must load a fresh, redacted item.
        if self.unsealed() {
            self.resume_item = self.saved_item_id();
        }
        self.epoch = EPOCH.load(Ordering::Acquire);
        self.page = Page::Starting;
        self.clear_inputs();
        self.items.clear();
        self.quick = None;
        self.menu = None;
        self.status = None;
        self.motion = motion::Motion::default();
        self.tab_scroll = Default::default();
        self.unseal_motion = None;
        self.notice = None;
        self.setup_mode = None;
        self.unlock_step = UnlockStep::Choose;
        self.undo_delete = None;
        self.generated = None;
        self.slider = None;
        if self.autofill.is_some() {
            finish_autofill(None, None);
            return;
        }
        if !self.busy {
            self.start(cx);
        }
        cx.notify();
    }
    fn tick(&mut self, cx: &mut Context<Self>) {
        if self.epoch != EPOCH.load(Ordering::Acquire) {
            self.reset(cx);
            return;
        }
        if self
            .undo_delete
            .is_some_and(|at| at.elapsed() >= Duration::from_secs(10))
        {
            self.undo_delete = None;
            cx.notify();
        }
        if !matches!(self.page, Page::Access | Page::Starting)
            && self
                .notice
                .as_ref()
                .is_some_and(|(_, at)| at.elapsed() >= Duration::from_secs(4))
        {
            self.notice = None;
            cx.notify();
        }
        if self.unsealed() {
            if expired(
                self.active_lease,
                self.last_input.elapsed(),
                self.opened.elapsed(),
                self.status.as_ref().and_then(|s| s.absolute_deadline),
                factorseal::personal::totp::unix_now(),
            ) {
                lock();
                return;
            }
            if !self.busy && self.save_before_timeout(cx) {
                return;
            }
            // Only genuine input renews the lease. Pairing and code refreshes are passive.
            if !self.busy
                && self.last_input > self.last_touch
                && self.last_touch.elapsed().as_secs() >= 10
            {
                self.last_touch = Instant::now();
                self.request(Request::Touch, cx, |this, response, _, _| {
                    if let Response::Status(status) = response {
                        if status.vault == VaultState::Unsealed {
                            this.status = Some(status);
                        } else {
                            lock();
                        }
                    }
                });
                return;
            }
        }
        if !self.busy {
            match self.page {
                Page::Item(_) => self.tick_item(cx),
                Page::Devices(_) => self.tick_devices(cx),
                Page::Home
                    if self.sync_poll.elapsed().as_secs() >= 3
                        && self.last_input.elapsed().as_secs() < 30
                        && self.status.as_ref().is_some_and(|s| s.paired) =>
                {
                    self.sync_poll = Instant::now();
                    self.request(Request::SyncView, cx, |this, response, _, cx| {
                        if let Response::Sync(view) = response
                            && view.last_exchange != this.last_exchange
                        {
                            this.last_exchange = view.last_exchange;
                            this.refresh_list(cx);
                        }
                    });
                }
                _ => {}
            }
        }
    }
    fn unsealed(&self) -> bool {
        self.status
            .as_ref()
            .is_some_and(|s| s.vault == VaultState::Unsealed)
    }
    fn request(
        &mut self,
        request: Request,
        cx: &mut Context<Self>,
        on_ok: impl FnOnce(&mut Self, Response, &mut Window, &mut Context<Self>) + 'static,
    ) {
        if self.busy || self.epoch != EPOCH.load(Ordering::Acquire) {
            return;
        }
        if matches!(request, Request::Unlock { .. })
            && !self.preferences.reduced_motion
            && !cx.reduce_motion()
        {
            self.unseal_motion = Some(UnsealMotion::at_speed(2.5));
        }
        self.busy = true;
        let epoch = self.epoch;
        let starting_sync =
            matches!(request, Request::SyncStart { .. }) && matches!(self.page, Page::Home);
        let job = cx.background_executor().spawn(async move {
            let result = crate::dispatch(request);
            if epoch != EPOCH.load(Ordering::Acquire) {
                crate::seal();
            }
            result
        });
        cx.spawn(async move |this, cx| {
            let response = job.await;
            let _ = this.update_in(cx, |this, window, cx| {
                this.busy = false;
                if epoch != EPOCH.load(Ordering::Acquire) {
                    this.reset(cx);
                    return;
                }
                match response {
                    Ok(response) => on_ok(this, response, window, cx),
                    Err(error)
                        if matches!(error.code, ErrorCode::Sealed | ErrorCode::SessionLocked)
                            && this.unsealed() =>
                    {
                        lock();
                    }
                    Err(error) => {
                        if starting_sync {
                            this.home(cx);
                        }
                        if matches!(this.page, Page::Access) {
                            if let Some(motion) = &mut this.unseal_motion {
                                if matches!(error.code, ErrorCode::Cancelled) {
                                    this.unseal_motion = None;
                                } else {
                                    motion.refuse();
                                }
                            }
                            match error.code {
                                ErrorCode::PasswordRejected => {
                                    this.message("Incorrect password. Try again.");
                                }
                                ErrorCode::Cancelled => this.notice = None,
                                _ => this.message(error.message),
                            }
                        } else {
                            this.message(error.message);
                        }
                    }
                }
                cx.notify();
            });
        })
        .detach();
        cx.notify();
    }
    fn message(&mut self, text: impl Into<String>) {
        self.notice = Some((text.into(), Instant::now()));
    }
    fn copy(&mut self, value: &str) {
        self.try_copy(value);
    }
    fn try_copy(&mut self, value: &str) -> bool {
        let copied = native::copy(value);
        self.message(if copied {
            "Copied. Clears in 30 seconds."
        } else {
            "Could not copy to the clipboard."
        });
        copied
    }
    fn clear_inputs(&mut self) {
        self.password_visible = false;
        if let Page::Transfer(page) = &mut self.page {
            page.reveal = None;
        }
        self.inputs.clear();
    }
    fn value(&self, key: &str, cx: &App) -> String {
        self.inputs
            .get(key)
            .map(|input| std::mem::take(&mut *input.read(cx).value()))
            .unwrap_or_default()
    }
    fn set_value(&mut self, key: &str, value: &str, window: &mut Window, cx: &mut Context<Self>) {
        if let Some(input) = self.inputs.get(key) {
            input.update(cx, |input, cx| input.set_value(value, window, cx));
        } else {
            self.input(key, value, "", true, window, cx);
        }
    }
    fn input(
        &mut self,
        key: impl Into<String>,
        initial: &str,
        placeholder: &str,
        secret: bool,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        self.field(key.into(), initial, placeholder, secret, false, window, cx)
    }
    // Template switches and inserting a custom field can move the same
    // protected input to a different row. Resolve its current key on Enter.
    fn next_input(&self, source: &Entity<SecretInputState>) -> Option<&Entity<SecretInputState>> {
        let (key, _) = self
            .inputs
            .iter()
            .find(|(_, i)| i.entity_id() == source.entity_id())?;
        let next = match key.as_str() {
            "pending-label" => "pending-value".to_owned(),
            "archive-passphrase" => "archive-confirm".to_owned(),
            _ if let Some(index) = key.strip_prefix("label-") => format!("value-{index}"),
            _ if let Page::Item(page) = &self.page => page.creation_next(key)?,
            _ => return None,
        };
        self.inputs.get(&next)
    }

    fn input_multiline(
        &mut self,
        key: impl Into<String>,
        initial: &str,
        placeholder: &str,
        secret: bool,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        self.field(key.into(), initial, placeholder, secret, true, window, cx)
    }
    #[allow(clippy::too_many_arguments)]
    fn field(
        &mut self,
        key: String,
        initial: &str,
        placeholder: &str,
        secret: bool,
        multi: bool,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        let is_label = key.starts_with("label-");
        let requested = matches!(&self.page,Page::Item(page) if page.focus.as_ref()==Some(&key));
        let first_password = key == "password";
        let grouped = matches!(&self.page, Page::Item(p) if p.creation_input(&key))
            || matches!(
                key.as_str(),
                "search" | "password" | "confirm" | "archive-passphrase" | "archive-confirm"
            );
        let input = self.inputs.entry(key).or_insert_with(|| {
            let input = cx.new(|cx| {
                let state = SecretInputState::new(window, cx)
                    .placeholder(placeholder.to_owned())
                    .masked(secret);
                let state = if grouped { state.bare() } else { state };
                let mut state = if multi {
                    state.multiline().wrapped().newline_on_enter()
                } else {
                    state
                };
                state.replace(initial, cx);
                state
            });
            cx.subscribe_in(
                &input,
                window,
                move |this, source, event: &input_style::InputEvent, window, cx| {
                    this.last_input = Instant::now();
                    if matches!(this.page, Page::Access)
                        && !this.busy
                        && this.epoch == EPOCH.load(Ordering::Acquire)
                    {
                        match event {
                            input_style::InputEvent::PressEnter { .. } => {
                                if first_password && let Some(confirm) = this.inputs.get("confirm")
                                {
                                    confirm.update(cx, |field, cx| field.focus(window, cx));
                                } else {
                                    this.submit_password(window, cx);
                                }
                            }
                            input_style::InputEvent::Change => this.notice = None,
                            input_style::InputEvent::Blur => {}
                        }
                    } else if matches!(event, input_style::InputEvent::Blur) {
                        this.finish_creation_input(source, window, cx);
                    } else if matches!(event, input_style::InputEvent::PressEnter { .. }) {
                        if let Some(input) = this.next_input(source) {
                            input.update(cx, |field, cx| field.focus(window, cx));
                        } else {
                            window.blur(cx);
                        }
                    }
                    cx.notify();
                },
            )
            .detach();
            input
        });
        if input.read(cx).is_bare() != grouped {
            input.update(cx, |input, cx| input.set_bare(grouped, cx));
        }
        if input.read(cx).is_masked() != secret {
            input.update(cx, |input, cx| input.set_masked(secret, cx));
        }
        let input = input.clone();
        if requested && let Page::Item(page) = &mut self.page {
            page.focus = None;
            input.update(cx, |field, cx| field.focus(window, cx));
            return reveal_field(input, self.scroll.clone(), is_label);
        }
        if self.viewport_height > self.available_height(window)
            && input.read(cx).focus_handle(cx).is_focused(window)
        {
            return reveal_field(input, self.scroll.clone(), is_label);
        }
        input.into_any_element()
    }
    fn button(
        &self,
        id: impl Into<ElementId>,
        text: impl Into<SharedString>,
        action: impl Fn(&mut Self, &mut Window, &mut Context<Self>) + 'static,
        cx: &mut Context<Self>,
    ) -> Stateful<Div> {
        let text = text.into();
        self.button_surface(id, text.clone(), gpui::Corners::all(0.5), action, cx)
            .px_3()
            .child(text)
    }

    fn button_surface(
        &self,
        id: impl Into<ElementId>,
        label: impl Into<SharedString>,
        radii: gpui::Corners<f32>,
        action: impl Fn(&mut Self, &mut Window, &mut Context<Self>) + 'static,
        cx: &mut Context<Self>,
    ) -> Stateful<Div> {
        div()
            .id(id)
            .role(Role::Button)
            .aria_label(label)
            .flex()
            .flex_none()
            .items_center()
            .justify_center()
            .min_h(px(48.))
            .min_w(px(48.))
            .rounded_tl(gpui::rems(radii.top_left))
            .rounded_tr(gpui::rems(radii.top_right))
            .rounded_bl(gpui::rems(radii.bottom_left))
            .rounded_br(gpui::rems(radii.bottom_right))
            .text_color(self.colors.fg)
            .bg(self.colors.panel)
            .font_weight(FontWeight::MEDIUM)
            .when(
                self.preferences.reduced_motion || cx.reduce_motion(),
                |button| button.active(|style| style.opacity(0.78)),
            )
            .when(
                !self.preferences.reduced_motion && !cx.reduce_motion(),
                |r| r.relative().child(self.contact_with_corners(cx, radii)),
            )
            .on_click(cx.listener(move |this, _, window, cx| {
                if !this.busy && this.epoch == EPOCH.load(Ordering::Acquire) {
                    this.last_input = Instant::now();
                    action(this, window, cx);
                    cx.notify();
                }
            }))
    }
    fn primary(
        &self,
        id: impl Into<ElementId>,
        text: impl Into<SharedString>,
        action: impl Fn(&mut Self, &mut Window, &mut Context<Self>) + 'static,
        cx: &mut Context<Self>,
    ) -> Stateful<Div> {
        self.button(id, text, action, cx)
            .bg(self.colors.fg)
            .text_color(self.colors.bg)
    }
    fn leave_tab(&mut self) {
        self.inputs.retain(|id, _| id == "search");
    }

    fn return_to_vault(&mut self, cx: &mut Context<Self>) {
        self.leave_tab();
        self.menu = None;
        self.page = Page::Home;
        self.refresh_list(cx);
    }

    fn home(&mut self, cx: &mut Context<Self>) {
        self.clear_inputs();
        self.menu = None;
        self.page = Page::Home;
        self.home_offset = 0;
        self.refresh_list(cx);
    }
    fn refresh_list(&mut self, cx: &mut Context<Self>) {
        self.request(Request::Items, cx, |this, response, _, cx| {
            if let Response::Items { items } = response {
                this.items = items;
                if let Some(id) = this.resume_item.take()
                    && this.items.iter().any(|item| item.id == id)
                {
                    this.open_item(id, cx);
                }
            }
        });
    }
}

static NESTED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
pub(crate) fn can_go_back() -> bool {
    NESTED.load(Ordering::Acquire)
}

impl Mobile {
    fn page_content(&mut self, window: &mut Window, cx: &mut Context<Self>) -> Div {
        match &self.page {
            Page::Starting | Page::Access => self.access_screen(window, cx),
            Page::Home => self.home_screen(window, cx),
            Page::Autofill => self.autofill_screen(window, cx),
            Page::Item(_) => self.item_screen(window, cx),
            Page::Transfer(_) => self.transfer_screen(window, cx),
            Page::Devices(_) => self.devices_screen(window, cx),
            Page::More => self.more_screen(cx),
            Page::Settings(pane) => self.settings_screen(*pane, cx),
            Page::Activity(entries) => self.activity_screen(entries, cx),
        }
    }
    fn update_colors(&mut self, window: &Window, cx: &mut App) {
        let dark = matches!(
            window.appearance(),
            WindowAppearance::Dark | WindowAppearance::VibrantDark
        );
        let system = self.preferences.system_colors.then(color::system).flatten();
        let dark = self.preferences.dark.unwrap_or(dark);
        self.colors = system.map_or_else(|| Colors::new(dark), |pair| pair[usize::from(dark)]);
        if cx.try_global::<Colors>().is_none_or(|c| *c != self.colors) {
            cx.set_global(self.colors);
        }
    }

    fn header(&self, page: &Page, cx: &mut Context<Self>) -> Div {
        // The host already excludes system bars and cutouts. Leave an
        // additional margin for the controls inside the usable area.
        let bar = div().flex().items_center().px_4().flex_none();
        if let Page::Item(page) = page {
            return bar.pt_5().pb_3().child(self.item_header(page, cx));
        }
        let bar = bar
            .mt_3()
            .h(px(56.))
            .child(
                svg()
                    .data(controls::MARK)
                    .size(px(36.))
                    .text_color(self.colors.fg),
            )
            .child(
                div()
                    .ml_1()
                    .flex_1()
                    .text_xl()
                    .font_weight(FontWeight::SEMIBOLD)
                    .child("FactorSeal"),
            )
            .child(
                div()
                    .id("seal")
                    .role(Role::Button)
                    .aria_label("Seal vault")
                    .flex()
                    .items_center()
                    .gap_2()
                    .h(px(48.))
                    .px_2()
                    .rounded_lg()
                    .relative()
                    .child(self.contact(cx))
                    .child(div().size(px(7.)).rounded_full().bg(self.colors.green))
                    .child(
                        div()
                            .text_sm()
                            .font_weight(FontWeight::SEMIBOLD)
                            .child("Seal"),
                    )
                    .child(
                        svg()
                            .data(controls::LOCK)
                            .size(px(17.))
                            .text_color(self.colors.fg),
                    )
                    .on_click(|_, _, _| lock()),
            );
        let title = match page {
            Page::Home => return bar,
            Page::More => "Settings",
            _ => "Devices",
        };
        div().flex().flex_col().flex_none().child(bar).child(
            div()
                .px_5()
                .pt_2()
                .pb_2()
                .text_3xl()
                .font_weight(FontWeight::SEMIBOLD)
                .child(title),
        )
    }
    fn undo(&self, cx: &mut Context<Self>) -> Div {
        div()
            .flex()
            .px_4()
            .items_center()
            .justify_between()
            .bg(self.colors.panel)
            .child("Item deleted")
            .child(self.button(
                "undo-delete",
                "Undo",
                |this, _, cx| {
                    this.request(Request::Restore, cx, |this, response, _, cx| {
                        this.undo_delete = None;
                        if let Response::Saved { id, .. } = response {
                            this.open_item(id, cx);
                        }
                    });
                },
                cx,
            ))
    }
    fn back_header(
        &self,
        title: &'static str,
        action: impl Fn(&mut Self, &mut Window, &mut Context<Self>) + 'static,
        cx: &mut Context<Self>,
    ) -> Div {
        div()
            .flex()
            .items_center()
            .gap_1()
            .child(self.icon_button("back", "Back", controls::BACK, action, cx))
            .child(
                div()
                    .text_xl()
                    .font_weight(FontWeight::SEMIBOLD)
                    .child(title),
            )
    }
    fn tab_icon(&self, index: usize, icon: &'static [u8], fill: f32) -> Div {
        let layer = |data: &'static [u8], ink, alpha| {
            svg()
                .absolute()
                .inset_0()
                .data(data)
                .size_full()
                .text_color(ink)
                .opacity(alpha)
        };
        div()
            .size(px(22.))
            .relative()
            .when(fill < 1., |d| {
                d.child(layer(icon, self.colors.muted, 1. - fill))
            })
            .when(fill > 0., |d| {
                d.child(layer(controls::TAB_ICONS[index], self.colors.fg, fill))
            })
    }

    fn navigation(&self, page: &Page, slide: f32, cx: &mut Context<Self>) -> Div {
        let mut bar = div()
            .flex()
            .flex_none()
            .border_t_1()
            .border_color(self.colors.line)
            .px_2()
            .py_1();
        for (index, (label, icon, active)) in [
            ("Vault", controls::USER, matches!(page, Page::Home)),
            (
                "Devices",
                controls::DEVICES,
                matches!(page, Page::Devices(_)),
            ),
            ("Settings", controls::SETTINGS, matches!(page, Page::More)),
        ]
        .into_iter()
        .enumerate()
        {
            let color = if active {
                self.colors.fg
            } else {
                self.colors.muted
            };
            bar = bar.child(
                div()
                    .id(("tab", index))
                    .role(Role::Button)
                    .aria_label(label)
                    .aria_toggled(if active {
                        Toggled::True
                    } else {
                        Toggled::False
                    })
                    .flex()
                    .flex_col()
                    .flex_1()
                    .items_center()
                    .justify_center()
                    .h(px(60.))
                    .text_color(color)
                    .text_xs()
                    .when(
                        !self.preferences.reduced_motion && !cx.reduce_motion(),
                        |r| r.relative().child(self.contact(cx)),
                    )
                    .gap_1()
                    .child(self.tab_icon(index, icon, if active { 1. - slide.abs() } else { 0. }))
                    .child(div().font_weight(FontWeight::SEMIBOLD).child(label))
                    .on_click(cx.listener(move |this, _, window, cx| {
                        if this.busy || this.epoch != EPOCH.load(Ordering::Acquire) {
                            return;
                        }
                        window.blur(cx);
                        if active {
                            this.scroll.set_offset(Point::default());
                        } else {
                            match index {
                                0 => this.return_to_vault(cx),
                                1 => this.devices(cx),
                                _ => {
                                    this.leave_tab();
                                    this.page = Page::More;
                                }
                            }
                        }
                        cx.notify();
                    })),
            );
        }
        bar.child(
            self.button("add-item", "", Self::show_picker, cx)
                .aria_label("Add item")
                .p_0()
                .mx_2()
                .rounded_xl()
                .bg(self.colors.fg)
                .child(
                    svg()
                        .data(controls::PLUS)
                        .size(px(24.))
                        .text_color(self.colors.bg),
                ),
        )
        .items_center()
    }
}
impl Mobile {
    // Undo only the scroll that revealed an input. A pan or page change
    // hands the position back to the user, even halfway through a gesture.
    fn move_keyboard(&mut self, bottom: gpui::Pixels) {
        let mut offset = self.scroll.offset();
        if self.keyboard == px(0.) && bottom > px(0.) {
            self.keyboard_anchor = Some(offset.y);
        } else if bottom < self.keyboard
            && let Some(anchor) = self.keyboard_anchor
        {
            let restore = (anchor - offset.y).clamp(px(0.), self.keyboard - bottom);
            if restore > px(0.) {
                offset.y += restore;
                self.scroll.set_offset(offset);
            }
        }
        if bottom == px(0.) {
            self.keyboard_anchor = None;
        }
        self.keyboard = bottom;
    }

    fn insets(&self, window: &Window) -> gpui::Edges<gpui::Pixels> {
        let mut insets = window.insets().effective();
        insets.bottom = insets.bottom.max(
            self.keyboard
                .min((window.viewport_size().height - insets.top).max(px(0.))),
        );
        insets
    }

    fn available_height(&self, window: &Window) -> gpui::Pixels {
        let insets = self.insets(window);
        window.viewport_size().height - insets.top - insets.bottom
    }
}

// Wait for the resized scroll container to lay out before accommodating the
// keyboard. Subsequent swipes are free to move the field out of view.
fn reveal_field(
    input: Entity<SecretInputState>,
    scroll: ScrollHandle,
    is_label: bool,
) -> AnyElement {
    div()
        .w_full()
        .child(input)
        .on_children_prepainted(move |bounds, window, _| {
            if let Some(field) = bounds.first().copied() {
                let scroll = scroll.clone();
                window.on_next_frame(move |window, _| {
                    let viewport = scroll.bounds();
                    let padding = px(12.);
                    let extra = if is_label { px(112.) } else { px(0.) };
                    let delta = (field.bottom() + padding + extra - viewport.bottom())
                        .max(px(0.))
                        .min((field.top() - viewport.top() - padding).max(px(0.)));
                    let delta = delta + (field.top() - viewport.top() - padding).min(px(0.));
                    if delta != px(0.) {
                        let mut offset = scroll.offset();
                        offset.y -= delta;
                        scroll.set_offset(offset);
                        window.refresh();
                    }
                });
            }
        })
        .into_any_element()
}

impl Mobile {
    fn restore_tab_scroll(&mut self) {
        let id = std::mem::discriminant(&self.page);
        let tab = match self.page {
            Page::Home => Some(0),
            Page::Devices(_) => Some(1),
            Page::More => Some(2),
            _ => None,
        };
        if self.page_id != id {
            self.keyboard_anchor = None;
            self.scroll = tab.map(|i| self.tab_scroll[i].clone()).unwrap_or_default();
            self.page_id = id;
        }
        if let Some(i) = tab {
            self.tab_scroll[i] = self.scroll.clone();
        }
    }

    fn screen(&self, window: &Window, cx: &mut Context<Self>) -> Div {
        let insets = self.insets(window);
        div()
            .font_family("IBM Plex Sans")
            .size_full()
            .flex()
            .flex_col()
            .bg(self.colors.bg)
            .text_color(self.colors.fg)
            .pt(insets.top)
            .pb(insets.bottom)
            .pl(insets.left)
            .pr(insets.right)
            .on_mouse_down(
                MouseButton::Left,
                cx.listener(|this, _, _, _| this.last_input = Instant::now()),
            )
    }

    fn finish_dismiss(&mut self, cx: &mut Context<Self>) {
        self.quick = None;
        self.menu = None;
        self.inputs.remove("pending-label");
        self.inputs.remove("pending-value");
        if let Page::Item(page) = &mut self.page {
            page.dismiss_actions();
        }
        cx.notify();
    }

    fn overlays(
        &mut self,
        mut screen: Div,
        window: &mut Window,
        vault: bool,
        cx: &mut Context<Self>,
    ) -> Div {
        let insets = self.insets(window);
        let overlay = match &self.page {
            Page::Item(page)
                if page.adding_field
                    && let Some(kind) = page.pending_field.clone() =>
            {
                Some(self.new_field_sheet(&kind, window, cx))
            }
            _ if self.menu == Some(Menu::New) => Some(self.new_sheet(cx)),
            Page::Item(page) if page.adding_field => Some(self.field_picker(page, cx)),
            Page::Item(page) if page.has_actions() || self.menu == Some(Menu::Item) => {
                Some(self.item_menu(page, cx))
            }
            Page::Transfer(page) if self.menu == Some(Menu::Format) => {
                Some(self.format_picker(page, cx))
            }
            Page::Settings(access::Pane::Security) => match self.menu {
                Some(Menu::Timer(timer)) => Some(self.timer_picker(timer, cx)),
                _ => None,
            },
            _ => self.quick.as_ref().map(|item| self.quick_actions(item, cx)),
        };
        if let Some(sheet) = overlay {
            screen = screen.child(
                sheet
                    .pt(insets.top + px(16.))
                    .pb(insets.bottom)
                    .px(insets.left.max(insets.right)),
            );
        } else if vault && let Some((text, _)) = &self.notice {
            let offset = if matches!(self.page, Page::Home | Page::More | Page::Devices(_)) {
                82.
            } else if matches!(self.page, Page::Item(_) | Page::Transfer(_)) {
                90.
            } else {
                16.
            };
            screen = screen.child(
                div()
                    .absolute()
                    .bottom(insets.bottom + px(offset))
                    .left_4()
                    .right_4()
                    .rounded_xl()
                    .px_4()
                    .py_3()
                    .text_center()
                    .text_sm()
                    .bg(self.colors.fg)
                    .text_color(self.colors.bg)
                    .child(text.clone()),
            );
        }
        screen
    }
}

impl Render for Mobile {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        if self.epoch != EPOCH.load(Ordering::Acquire) {
            self.reset(cx);
        }
        self.step_back_gesture(window, cx);
        self.update_colors(window, cx);
        let insets = self.insets(window);
        self.restore_tab_scroll();
        self.sync_generator();
        let vault = self.unsealed();
        let nested = self.has_sheet()
            || self.setup_mode.is_some()
            || self.unlock_step == UnlockStep::Password
            || vault && !matches!(self.page, Page::Home);
        if NESTED.swap(nested, Ordering::AcqRel) != nested {
            #[cfg(target_os = "android")]
            native::sync_back_target();
        }
        let mut screen = self.screen(window, cx);
        // Fetch the inventory during the turn. Never defer sealing or authentication.
        if vault && let Some(motion) = self.unseal_motion {
            if motion.holds_card(Instant::now()) && !self.preferences.reduced_motion {
                window.request_animation_frame();
                return screen.child(
                    div()
                        .pt_4()
                        .child(self.unlock_brand(f32::from(self.available_height(window)))),
                );
            }
            self.unseal_motion = None;
        }
        if vault
            && matches!(
                self.page,
                Page::Home | Page::Item(_) | Page::Devices(_) | Page::More
            )
        {
            screen = screen.child(self.header(&self.page, cx));
        }
        let slide = self.animate(window, cx);
        let edge = self.edge_offset(window);
        let content = self
            .page_content(window, cx)
            .relative()
            .top(px(edge))
            .left(px(26. * slide))
            .opacity(1. - 0.36 * slide.abs());
        self.viewport_height = self.available_height(window);
        screen = screen.child(
            div()
                .id("content")
                .track_scroll(&self.scroll)
                .flex_1()
                .min_h_0()
                .overflow_y_scroll()
                .px_4()
                .pb_4()
                .pt(match self.page {
                    Page::Item(_) => px(0.),
                    Page::Home => px(6.),
                    _ => px(16.),
                })
                .child(content),
        );
        let footer = match &self.page {
            Page::Item(page) => self.item_footer(page, cx),
            Page::Transfer(page) => self.transfer_action(page, cx),
            _ => None,
        };
        if let Some(action) = footer {
            screen = screen.child(action.opacity(1. - slide.abs()));
        }
        if self.undo_delete.is_some() && matches!(self.page, Page::Home) {
            screen = screen.child(
                self.undo(cx)
                    .absolute()
                    .bottom(insets.bottom + px(82.))
                    .left_4()
                    .right_4()
                    .rounded_xl()
                    .occlude(),
            );
        }
        if matches!(self.page, Page::Home | Page::Devices(_) | Page::More) {
            screen = screen.child(self.navigation(&self.page, slide, cx));
        }
        screen = self.overlays(screen, window, vault, cx);
        screen = self.back_layers(screen, window, cx);
        screen = screen.child(Self::watch_gestures(cx));
        if !vault {
            let epoch = self.epoch;
            window.on_next_frame(move |_, _| {
                if EPOCH.load(Ordering::Acquire) == epoch {
                    LOCKED_FRAME.store(epoch, Ordering::Release);
                }
            });
        }
        screen
    }
}

#[cfg(test)]
mod tests {
    use super::{Duration, Lease, expired};
    #[test]
    fn active_input_cannot_extend_the_absolute_lease() {
        let lease = Lease {
            idle_seconds: 60,
            maximum_seconds: 900,
        };
        let seconds = Duration::from_secs;
        assert!(!expired(lease, seconds(59), seconds(899), Some(100), 99));
        assert!(expired(lease, seconds(60), seconds(60), None, 0));
        assert!(expired(lease, seconds(0), seconds(900), None, 0));
        assert!(expired(lease, seconds(0), seconds(0), Some(100), 100));
    }
}
