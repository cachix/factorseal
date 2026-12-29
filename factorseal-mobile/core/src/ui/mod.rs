//! Mobile GPUI front end. Call the same typed requests as the platform bridges,
//! without serializing secrets through Kotlin or Swift.
#![cfg_attr(not(any(target_os = "ios", target_os = "android")), allow(dead_code))]
use crate::api::{
    self, Access, Code, Draft, ErrorCode, Factor, Field, FieldType, Format, ImportComparison,
    ImportItem, ImportValue, Item, Kind, Lease, Request, Response, Scan, Secret, Section, Status,
    Summary, SyncView, TransferKey, VaultState,
};
use controls::{Say as _, breakable};
use gpui::Focusable as _;
use gpui::accesskit::{Action, ActionData, Live};
use gpui::{
    AnyElement, App, Bounds, Div, ElementId, Entity, FontWeight, Global, Hsla, MouseButton,
    PaintQuad, Point, Role, ScrollHandle, SharedString, Stateful, Toggled, Window,
    WindowAppearance, WindowOptions, div, point, prelude::*, px, rgb, size, svg,
};
use item::ItemPage;
use motion::Face;
use secret_input::SecretInputState;
use std::{
    collections::{HashMap, HashSet},
    sync::{
        Mutex, PoisonError,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, Instant, SystemTime},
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
mod secret_input;
mod transfer;
mod unlock_animation;
use unlock_animation::UnsealMotion;

#[cfg(target_os = "android")]
use crate::gpui_android as native;
#[cfg(target_os = "ios")]
use crate::gpui_ios as native;
#[cfg(not(any(target_os = "ios", target_os = "android")))]
mod native {
    pub fn biometric_available() -> bool {
        true
    }
    pub fn cancel_requests() {}
    pub fn device_name() -> Option<String> {
        None
    }
    pub fn clear_clipboard() {}
    pub fn hold_feedback() {}
    pub fn copy(_: &str, _: u64) -> bool {
        false
    }
    pub fn open_website(_: &str) -> bool {
        false
    }
    pub fn paste(cx: &gpui::App) -> Option<String> {
        cx.read_from_clipboard()?.text()
    }
    pub fn forget_paste(cx: &gpui::App) {
        cx.write_to_clipboard(gpui::ClipboardItem::new_string(String::new()));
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

// The warning, last safe save and lock use the same deadlines. User activity
// can reset the idle timer, never the session limit or the vault deadline.
struct SealClock {
    idle: u64,
    session: u64,
}

impl SealClock {
    fn new(lease: Lease, idle: Duration, open: Duration, absolute: Option<u64>, now: u64) -> Self {
        let limit = lease.maximum_seconds.saturating_sub(open.as_secs());
        Self {
            idle: lease.idle_seconds.saturating_sub(idle.as_secs()),
            session: absolute.map_or(limit, |deadline| limit.min(deadline.saturating_sub(now))),
        }
    }

    fn seconds(&self) -> u64 {
        self.idle.min(self.session)
    }

    fn warning(&self) -> Option<u64> {
        let seconds = self.seconds();
        (1..=20).contains(&seconds).then_some(seconds)
    }

    fn save_due(&self) -> bool {
        self.idle <= 3 || self.session <= 15
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Undo {
    Delete,
    Edit,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Menu {
    DiscardReview,
    ReplaceImport,
    DiscardField,
    New,
    Timer(access::Timer),
    Item,
    Format,
    Device(devices::Input),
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
    Pairing { view: Box<SyncView>, matched: bool },
    Activity(activity::Log),
    Transfer(Box<Transfer>),
}
// A stale operation should take the user back to the decision they made,
// not retry a write against the latest version.
enum Recovery {
    StartSync,
    BiometricUnlock,
    SaveEdits,
    List,
    Reveal,
    Autofill,
    Item,
    Restore,
    Other,
}

enum Event {
    Foreground,
    Lock,
    Scan(Scan),
    File(Option<Zeroizing<Vec<u8>>>),
    Saved,
    Back,
    Predictive(predictive::Gesture),
    Keyboard(f32),
}
const REVEAL_TIME: Duration = Duration::from_secs(30);
static EVENTS: Mutex<Option<async_channel::Sender<(u64, Event)>>> = Mutex::new(None);
static EPOCH: AtomicU64 = AtomicU64::new(1);
static LOCKED_FRAME: AtomicU64 = AtomicU64::new(0);
static CANCELLED_SCANS: AtomicU64 = AtomicU64::new(0);
fn post(event: Event) {
    if let Some(tx) = EVENTS
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .as_ref()
    {
        let _ = tx.try_send((EPOCH.load(Ordering::Acquire), event));
    }
}
pub(crate) fn scanned(result: Scan) {
    post(Event::Scan(result));
}
#[cfg_attr(not(target_os = "android"), allow(dead_code))]
pub(crate) fn cancel_scan() {
    CANCELLED_SCANS.fetch_add(1, Ordering::AcqRel);
}
/// Drop a camera result if the vault sealed or the user cancelled while the
/// frame was being read. Returns whether the result was delivered.
#[cfg_attr(not(target_os = "android"), allow(dead_code))]
pub(crate) fn scan_frame(read: impl FnOnce() -> Scan) -> bool {
    let session = || {
        (
            EPOCH.load(Ordering::Acquire),
            CANCELLED_SCANS.load(Ordering::Acquire),
        )
    };
    let started = session();
    let result = read();
    if matches!(result, Scan::Nothing) || started != session() {
        return false;
    }
    scanned(result);
    true
}
pub(crate) fn file_picked(bytes: Option<Vec<u8>>) {
    post(Event::File(bytes.map(Zeroizing::new)));
}
#[cfg_attr(not(any(target_os = "ios", target_os = "android")), allow(dead_code))]
pub(crate) fn file_saved() {
    post(Event::Saved);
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
    seal();
    native::clear_clipboard();
}
/// Leaving the app seals it too, but a copied password still has to reach the
/// app it was copied for. The host clears it when the copy expires.
pub(crate) fn background() {
    seal();
}
fn seal() {
    EPOCH.fetch_add(1, Ordering::AcqRel);
    crate::seal();
    native::cancel_requests();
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
    offer_autofill: bool,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum UnlockStep {
    Choose,
    Password,
    PasswordFallback,
    KeyInvalidated,
}

// How strong a new vault password is, and the job still working that out.
#[derive(Default)]
struct Rating {
    strength: Option<factorseal::personal::generator::Strength>,
    _job: Option<gpui::Task<()>>,
}

#[derive(Clone, Copy)]
struct Timers {
    lease: Lease,
    clipboard_seconds: u64,
}

const DEFAULT_TIMERS: Timers = Timers {
    lease: Lease {
        idle_seconds: 300,
        maximum_seconds: 28_800,
    },
    clipboard_seconds: 30,
};

struct Mobile {
    directory: String,
    platform: api::Platform,
    page: Page,
    autofill: Option<autofill::Autofill>,
    colors: Colors,
    inputs: HashMap<String, Entity<SecretInputState>>,
    items: Vec<Summary>,
    list: home::List,
    quick: Option<Item>,
    menu: Option<Menu>,
    unfiltered: Option<ScrollHandle>,
    setup_mode: Option<usize>,
    vault_rating: Rating,
    motion: motion::Motion,
    unseal_motion: Option<UnsealMotion>,
    password_visible: Option<Instant>,
    unlock_step: UnlockStep,
    device_name: String,
    preferences: Preferences,
    generator: factorseal::personal::generator::Options,
    generated: Option<generator::Preview>,
    slider: Option<(generator::Measure, usize)>,
    undo: Option<(Undo, Instant)>,
    // The item last written here and when, in seconds since 1970.
    written: Option<(String, u64)>,
    status: Option<Status>,
    timers: Timers,
    busy: bool,
    saving: bool,
    // A foreground action can take this handle and supersede a passive read.
    poll: Option<async_channel::Receiver<()>>,
    notice: Option<(String, Instant)>,
    epoch: u64,
    last_input: Instant,
    opened: Instant,
    last_touch: Instant,
    active_lease: Lease,
    save_attempt: Option<Instant>,
    resume_item: Option<String>,
    parked: Option<item::Parked>,
    // Inputs changed while a request was running.
    edited: HashSet<gpui::EntityId>,
    last_exchange: Option<u64>,
    sync_poll: Instant,
    scroll: ScrollHandle,
    page_id: std::mem::Discriminant<Page>,
    tab_scroll: [ScrollHandle; 3],
    viewport_height: gpui::Pixels,
    reveal_next: Option<gpui::EntityId>,
    #[cfg(target_os = "android")]
    editor: Option<(gpui::EntityId, native::EditorHint)>,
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
    let autofill = match request.map(|json| autofill::Autofill::parse(&json)) {
        Some(None) => {
            finish_autofill(None, None);
            return;
        }
        form => form.flatten(),
    };
    register_fonts(cx);
    let (tx, rx) = async_channel::unbounded();
    *EVENTS.lock().unwrap_or_else(PoisonError::into_inner) = Some(tx);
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
                list: home::List::Loading,
                quick: None,
                menu: None,
                unfiltered: None,
                setup_mode: None,
                vault_rating: Rating::default(),
                motion: motion::Motion::default(),
                unseal_motion: None,
                password_visible: None,
                unlock_step: UnlockStep::Choose,
                device_name: String::new(),
                preferences: Preferences::default(),
                generator: factorseal::personal::generator::Options::default(),
                generated: None,
                slider: None,
                undo: None,
                written: None,
                status: None,
                timers: DEFAULT_TIMERS,
                busy: false,
                saving: false,
                poll: None,
                notice: None,
                epoch: EPOCH.load(Ordering::Acquire),
                last_input: now,
                opened: now,
                last_touch: now,
                save_attempt: None,
                resume_item: None,
                parked: None,
                edited: HashSet::new(),
                last_exchange: None,
                sync_poll: now,
                active_lease: DEFAULT_TIMERS.lease,
                scroll: ScrollHandle::new(),
                page_id: std::mem::discriminant(&Page::Starting),
                tab_scroll: Default::default(),
                viewport_height: px(0.),
                reveal_next: None,
                #[cfg(target_os = "android")]
                editor: None,
                keyboard: px(0.),
                keyboard_anchor: None,
            };
            app.load_settings();
            if app.autofill.is_some() {
                app.timers.lease = Lease {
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
            Mobile::tick_each_second(cx);
            app
        })
    })
    .expect("open the mobile vault");
}

impl Mobile {
    fn tick_each_second(cx: &mut Context<Self>) {
        cx.spawn(async move |this, cx| {
            loop {
                cx.background_executor().timer(Duration::from_secs(1)).await;
                if this.update(cx, Self::tick).is_err() {
                    break;
                }
            }
        })
        .detach();
    }

    fn handle(&mut self, event: Event, window: &mut Window, cx: &mut Context<Self>) {
        match event {
            Event::Keyboard(bottom) => self.move_keyboard(px(bottom.max(0.))),
            Event::Lock => {
                window.blur(cx);
                self.reset(cx);
            }
            Event::Foreground => self.offer_biometrics(cx),
            Event::Scan(Scan::Pairing { ticket }) if matches!(self.page, Page::Devices(_)) => {
                self.join_scan(ticket.0, cx);
            }
            Event::Scan(Scan::OneTimePassword {
                value,
                issuer,
                account,
            }) if matches!(self.page, Page::Item(_)) => {
                self.item_scan(value.0, issuer, account, window, cx);
            }
            Event::Scan(Scan::Nothing) => {}
            Event::Scan(_) => self.message("This code is for a different action."),
            Event::Saved => {
                let backup = matches!(&self.page, Page::Transfer(page) if page.is_backup());
                self.message(if backup {
                    "Backup saved."
                } else {
                    "File saved."
                });
                cx.notify();
            }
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
            Event::Back if self.slide_back(cx) => {}
            Event::Back => self.go_back(window, cx),
        }
        cx.notify();
    }
    fn go_back(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        match self.page {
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
            Page::Pairing { .. } => self.back_to_devices(),
            Page::Home if self.searching(cx) => {
                window.blur(cx);
                self.clear_search(window, cx);
            }
            Page::Home => lock(),
            _ => self.return_to_vault(cx),
        }
    }
    fn reset(&mut self, cx: &mut Context<Self>) {
        // Retain only the opaque ID and unsaved edits. The next session must
        // load a fresh, redacted item.
        if self.unsealed() {
            self.resume_item = self.saved_item_id();
            self.park_edits(cx);
        }
        self.epoch = EPOCH.load(Ordering::Acquire);
        self.page = Page::Starting;
        self.clear_inputs();
        self.items.clear();
        self.list = home::List::Loading;
        self.edited.clear();
        self.quick = None;
        self.menu = None;
        self.status = None;
        self.motion = motion::Motion::default();
        self.tab_scroll = Default::default();
        self.unfiltered = None;
        self.unseal_motion = None;
        self.notice = None;
        self.setup_mode = None;
        self.unlock_step = UnlockStep::Choose;
        self.undo = None;
        self.written = None;
        self.generated = None;
        self.slider = None;
        if let Some(form) = &mut self.autofill {
            form.clear();
            finish_autofill(None, None);
            return;
        }
        if !self.busy {
            self.start(cx);
        }
        cx.notify();
    }
    fn seal_clock(&self) -> SealClock {
        SealClock::new(
            self.active_lease,
            self.last_input.elapsed(),
            self.opened.elapsed(),
            self.status.as_ref().and_then(|s| s.absolute_deadline),
            factorseal::personal::totp::unix_now(),
        )
    }

    fn tick(&mut self, cx: &mut Context<Self>) {
        if let Some(parked) = &mut self.parked {
            parked.expire(factorseal::personal::totp::unix_now());
        }
        if self.epoch != EPOCH.load(Ordering::Acquire) {
            self.reset(cx);
            return;
        }
        let masked = match &mut self.page {
            Page::Item(page) => page.hide_expired(),
            Page::Transfer(page) => page.hide_expired(),
            Page::Access => self
                .password_visible
                .take_if(|at| at.elapsed() >= REVEAL_TIME)
                .is_some(),
            _ => false,
        };
        if masked {
            cx.notify();
        }
        if self
            .undo
            .take_if(|(_, at)| at.elapsed() >= Duration::from_secs(10))
            .is_some()
        {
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
            let clock = self.seal_clock();
            if clock.seconds() == 0 {
                lock();
                return;
            }
            if clock.warning().is_some() && matches!(&self.page, Page::Item(page) if page.editing) {
                cx.notify();
            }
            if !self.busy && clock.save_due() && self.save_before_timeout(cx) {
                return;
            }
            // Only genuine input renews the lease. Pairing and code refreshes are passive.
            if !self.busy
                && self.poll.is_none()
                && self.last_input > self.last_touch
                && self.last_touch.elapsed().as_secs() >= 10
            {
                self.last_touch = Instant::now();
                self.poll(Request::Touch, cx, |this, response, _| {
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
                Page::Devices(_) | Page::Pairing { .. } => self.tick_devices(cx),
                Page::Home
                    if self.sync_poll.elapsed().as_secs() >= 3
                        && self.last_input.elapsed().as_secs() < 30
                        && self.status.as_ref().is_some_and(|s| s.paired) =>
                {
                    self.sync_poll = Instant::now();
                    self.poll(Request::SyncView, cx, |this, response, cx| {
                        if matches!(this.page, Page::Home)
                            && let Response::Sync(view) = response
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
    fn dispatch(epoch: u64, request: Request) -> Option<crate::core::Outcome<Response>> {
        if epoch != EPOCH.load(Ordering::Acquire) {
            return None;
        }
        let result = crate::dispatch(request);
        if epoch != EPOCH.load(Ordering::Acquire) {
            crate::seal();
            return None;
        }
        Some(result)
    }

    fn poll(
        &mut self,
        request: Request,
        cx: &mut Context<Self>,
        on_ok: impl FnOnce(&mut Self, Response, &mut Context<Self>) + 'static,
    ) {
        debug_assert!(matches!(
            request,
            Request::SyncView | Request::Codes { .. } | Request::Activity | Request::Touch
        ));
        if self.busy || self.poll.is_some() || self.epoch != EPOCH.load(Ordering::Acquire) {
            return;
        }
        let refreshing_codes = matches!(request, Request::Codes { .. });
        let optional = matches!(request, Request::Activity);
        // Keep dispatch serialized without disabling the UI. Closing the sender
        // releases a queued command before the UI thread receives the poll result.
        let (finished, pending) = async_channel::bounded(1);
        self.poll = Some(pending.clone());
        let epoch = self.epoch;
        let job = cx.background_executor().spawn(async move {
            let result = Self::dispatch(epoch, request);
            drop(finished);
            result
        });
        cx.spawn(async move |this, cx| {
            let response = job.await;
            let _ = this.update(cx, |this, cx| {
                if this.poll.take_if(|p| p.same_channel(&pending)).is_none() {
                    return;
                }
                let Some(response) = response.filter(|_| epoch == EPOCH.load(Ordering::Acquire))
                else {
                    return;
                };
                match response {
                    Ok(response) => on_ok(this, response, cx),
                    Err(error)
                        if matches!(error.code, ErrorCode::Sealed | ErrorCode::SessionLocked) =>
                    {
                        lock();
                    }
                    Err(_) if refreshing_codes => {
                        // Do not reopen the vault item and renew the idle timer.
                        if let Page::Item(page) = &mut this.page {
                            page.invalidate_codes();
                        }
                    }
                    Err(_) if optional => {}
                    Err(error) => this.message(error.message),
                }
                cx.notify();
            });
        })
        .detach();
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
        let pending = self.poll.take();
        self.busy = true;
        let epoch = self.epoch;
        let recovery = match request {
            Request::Unlock { ref group, .. } if group.as_slice() == [Factor::Biometric] => {
                Recovery::BiometricUnlock
            }
            Request::SyncStart { .. } if matches!(self.page, Page::Home) => Recovery::StartSync,
            Request::Save {
                version: Some(_), ..
            } => Recovery::SaveEdits,
            Request::Fill { .. } | Request::SaveLogin { .. } => Recovery::Autofill,
            Request::Reveal { .. } => Recovery::Reveal,
            Request::Item { .. }
            | Request::Edit { .. }
            | Request::Codes { .. }
            | Request::Delete { .. }
            | Request::Favorite { .. } => Recovery::Item,
            Request::Restore => Recovery::Restore,
            Request::Items => Recovery::List,
            _ => Recovery::Other,
        };
        let job = cx.background_executor().spawn(async move {
            if let Some(pending) = pending {
                let _ = pending.recv().await;
            }
            Self::dispatch(epoch, request)
        });
        cx.spawn(async move |this, cx| {
            let response = job.await;
            let _ = this.update_in(cx, |this, window, cx| {
                this.busy = false;
                this.saving = false;
                let Some(response) = response.filter(|_| epoch == EPOCH.load(Ordering::Acquire))
                else {
                    this.reset(cx);
                    return;
                };
                match response {
                    Ok(response) => on_ok(this, response, window, cx),
                    Err(error)
                        if matches!(error.code, ErrorCode::Sealed | ErrorCode::SessionLocked)
                            && this.unsealed() =>
                    {
                        lock();
                    }
                    Err(error) => this.request_error(error, recovery, window, cx),
                }
                cx.notify();
            });
        })
        .detach();
        cx.notify();
    }
    fn request_error(
        &mut self,
        error: crate::core::Failure,
        recovery: Recovery,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if error.code == ErrorCode::WeakPassword {
            // The core, not the UI, enforces the policy for new passwords.
            // Return to the first field, not to a now-stale confirmation.
            if let Page::Transfer(page) = &mut self.page {
                self.inputs.remove("archive-confirm");
                page.validation = Some("Use a stronger passphrase. Try several unrelated words.");
                self.correct_input("archive-passphrase", window, cx);
                return;
            }
            if matches!(self.page, Page::Access) {
                self.inputs.remove("confirm");
                self.correct_input("password", window, cx);
            }
        }
        let biometric_unlock = matches!(recovery, Recovery::BiometricUnlock);
        match (recovery, error.code) {
            (Recovery::StartSync, _) => self.home(cx),
            (Recovery::SaveEdits, ErrorCode::Changed | ErrorCode::NotFound) => {
                self.save_conflict(error.code == ErrorCode::NotFound);
                return;
            }
            (Recovery::Autofill, ErrorCode::Changed | ErrorCode::NotFound) => {
                self.refresh_autofill(cx);
                return;
            }
            (Recovery::Item | Recovery::Reveal, ErrorCode::Changed)
            | (Recovery::Reveal, ErrorCode::NotFound) => {
                self.message(if error.code == ErrorCode::NotFound {
                    "Value unavailable. Review the item again."
                } else {
                    "Item changed. Review it again."
                });
                if let Some(id) = self.saved_item_id() {
                    self.open_item(id, cx);
                } else {
                    self.refresh_list(cx);
                }
                return;
            }
            (Recovery::Item, ErrorCode::NotFound) => {
                if matches!(self.page, Page::Item(_)) {
                    self.return_to_list(cx);
                } else if matches!(self.page, Page::Home) {
                    self.refresh_list(cx);
                }
                self.message("That item is no longer available.");
                return;
            }
            (Recovery::List, _) if self.items.is_empty() => {
                self.list = home::List::Failed(error.message);
                return;
            }
            (Recovery::Restore, ErrorCode::Changed) => {
                self.undo = None;
                self.message("This item changed again, so it was left as it is.");
                return;
            }
            (Recovery::Restore, _) => self.undo = None,
            _ => {}
        }
        if matches!(self.page, Page::Access) {
            if let Some(motion) = &mut self.unseal_motion {
                if matches!(error.code, ErrorCode::Cancelled) {
                    self.unseal_motion = None;
                } else {
                    motion.refuse();
                }
            }
            self.access_failed(error, biometric_unlock);
        } else {
            self.message(error.message);
        }
    }

    fn message(&mut self, text: impl Into<String>) {
        self.notice = Some((text.into(), Instant::now()));
    }
    fn copy(&mut self, value: &str, feedback: Option<&'static str>) -> bool {
        if native::copy(value, self.timers.clipboard_seconds) {
            self.notice = feedback.map(|message| (message.to_owned(), Instant::now()));
            true
        } else {
            self.message("Could not copy to the clipboard.");
            false
        }
    }

    fn clear_inputs(&mut self) {
        self.clear_page_inputs();
        self.inputs.clear();
        self.vault_rating = Rating::default();
    }
    // Keep Vault search across tab and nested page changes, never across sealing.
    fn clear_page_inputs(&mut self) {
        self.reveal_next = None;
        self.password_visible = None;
        if let Page::Transfer(page) = &mut self.page {
            page.reveal = None;
            page.validation = None;
        }
        self.inputs.retain(|key, _| key == "search");
    }
    fn correct_input(&mut self, key: &str, window: &mut Window, cx: &mut Context<Self>) {
        if let Some(input) = self.inputs.get(key) {
            self.reveal_next = Some(input.entity_id());
            input.update(cx, |field, cx| {
                field.focus(window, cx);
                field.select_all(cx);
            });
        }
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
    fn next_key(&self, key: &str) -> Option<String> {
        match key {
            "password"
                if matches!(self.page, Page::Access) && self.inputs.contains_key("confirm") =>
            {
                Some("confirm".into())
            }
            "pending-label" => Some("pending-value".into()),
            "archive-passphrase" if self.inputs.contains_key("archive-confirm") => {
                Some("archive-confirm".into())
            }
            _ if let Page::Item(page) = &self.page => page.next_field(key),
            _ => None,
        }
    }

    fn advance_input(
        &mut self,
        source: &Entity<SecretInputState>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let next = self
            .inputs
            .iter()
            .find(|(_, input)| input.entity_id() == source.entity_id())
            .and_then(|(key, _)| self.next_key(key));
        if let Some(next) = next
            && let Some(field) = self.inputs.get(&next)
        {
            // Move focus before rendering. A transfer during layout can leave
            // the previous input handler attached for one more keystroke.
            field.update(cx, |input, cx| input.focus(window, cx));
            if !self.has_sheet() {
                self.reveal_next = Some(field.entity_id());
            }
        } else {
            window.blur(cx);
        }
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
    fn input_name(&self, key: &str, placeholder: &str) -> SharedString {
        let field = match &self.page {
            Page::Item(page) => page.input_name(key),
            _ => None,
        };
        field
            .or_else(|| (!placeholder.is_empty()).then(|| placeholder.to_owned()))
            .unwrap_or_else(|| "Name".to_owned())
            .into()
    }
    // The shared editor draws its own text, so describe it to screen readers here.
    fn describe_input(
        key: &str,
        input: &Entity<SecretInputState>,
        name: SharedString,
        cx: &App,
    ) -> Stateful<Div> {
        let state = input.read(cx);
        let value = state.value();
        // A masked value never leaves the editor. Report only its length.
        let (role, value) = if state.is_masked() {
            (Role::PasswordInput, "•".repeat(value.chars().count()))
        } else {
            (Role::TextInput, value.to_string())
        };
        // Screen readers activate a field with either action.
        let focus = |handle: gpui::FocusHandle| {
            move |_: Option<&ActionData>, window: &mut Window, cx: &mut App| {
                window.focus(&handle, cx);
            }
        };
        let handle = state.focus_handle(cx);
        div()
            .id(format!("{key}-input-{}", look(state)))
            .role(role)
            .aria_label(name)
            .aria_value(value)
            .on_a11y_action(Action::Click, focus(handle.clone()))
            .on_a11y_action(Action::Focus, focus(handle))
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
        let validation = match &self.page {
            Page::Item(page) => page
                .validation
                .as_ref()
                .filter(|(k, _)| k == &key)
                .map(|(_, error)| error.clone()),
            _ => None,
        };
        let first_password = key == "password";
        let name = self.input_name(&key, placeholder);
        let id = key.clone();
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
                    this.field_event(source, event, first_password, window, cx);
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
            if !input.focus_handle(cx).is_focused(window) {
                input.update(cx, |field, cx| field.focus(window, cx));
            }
        }
        let reveal = requested
            || self
                .reveal_next
                .take_if(|id| *id == input.entity_id())
                .is_some()
            || (self.viewport_height > self.available_height(window)
                && input.read(cx).focus_handle(cx).is_focused(window)
                && !(matches!(self.page, Page::Access) && self.room_for_access_form(window)));
        let input = Self::describe_input(&id, &input, name, cx)
            .w_full()
            .child(input);
        let field = if let Some(error) = validation {
            div()
                .flex()
                .flex_col()
                .w_full()
                .child(input)
                .child(
                    div()
                        .text_sm()
                        .text_color(self.colors.red)
                        .px_2()
                        .py_1()
                        .say(error),
                )
                .into_any_element()
        } else {
            input.into_any_element()
        };
        if reveal {
            reveal_field(field, self.scroll.clone(), is_label)
        } else {
            field
        }
    }

    fn field_event(
        &mut self,
        source: &Entity<SecretInputState>,
        event: &input_style::InputEvent,
        first_password: bool,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.last_input = Instant::now();
        if matches!(self.page, Page::Access)
            && !self.busy
            && self.epoch == EPOCH.load(Ordering::Acquire)
        {
            match event {
                input_style::InputEvent::PressEnter { .. } => {
                    if first_password && let Some(confirm) = self.inputs.get("confirm") {
                        confirm.update(cx, |field, cx| field.focus(window, cx));
                    } else {
                        self.submit_password(window, cx);
                    }
                }
                input_style::InputEvent::Change => {
                    self.notice = None;
                    if first_password {
                        self.rate_vault_password(source, cx);
                    }
                }
                input_style::InputEvent::Blur => {}
            }
        } else if matches!(event, input_style::InputEvent::Change) {
            if matches!(self.menu, Some(Menu::Device(_))) {
                self.notice = None;
            }
            if self.busy {
                self.edited.insert(source.entity_id());
            }
            self.clear_field_error(source);
            self.rate_login_password(source, cx);
        } else if matches!(event, input_style::InputEvent::Blur) {
            self.finish_creation_input(source, window, cx);
        } else if matches!(event, input_style::InputEvent::PressEnter { .. }) {
            self.advance_input(source, window, cx);
        }
        cx.notify();
    }

    fn clear_field_error(&mut self, source: &Entity<SecretInputState>) {
        if let Page::Transfer(page) = &mut self.page {
            page.validation = None;
        }
        if let Page::Item(page) = &mut self.page
            && let Some((key, _)) = &page.validation
            && self
                .inputs
                .get(key)
                .is_some_and(|input| input.entity_id() == source.entity_id())
        {
            page.validation = None;
        }
    }
    fn button(
        &self,
        id: impl Into<ElementId>,
        text: impl Into<SharedString>,
        action: impl Fn(&mut Self, &mut Window, &mut Context<Self>) + 'static,
        cx: &mut Context<Self>,
    ) -> Stateful<Div> {
        let text = text.into();
        let face = Face::Solid(self.colors.panel);
        self.button_on(id, text.clone(), BUTTON_RADII, face, action, cx)
            .px_3()
            .child(text)
    }

    /// A button without a background, for the less important of two choices and
    /// for rows of a menu.
    fn quiet(
        &self,
        id: impl Into<ElementId>,
        text: impl Into<SharedString>,
        action: impl Fn(&mut Self, &mut Window, &mut Context<Self>) + 'static,
        cx: &mut Context<Self>,
    ) -> Stateful<Div> {
        let text = text.into();
        self.button_surface(id, text.clone(), BUTTON_RADII, action, cx)
            .bg(gpui::transparent_black())
            .px_3()
            .child(text)
    }

    fn button_base(
        &self,
        id: impl Into<ElementId>,
        label: impl Into<SharedString>,
        radii: gpui::Corners<f32>,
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
    }

    fn button_surface(
        &self,
        id: impl Into<ElementId>,
        label: impl Into<SharedString>,
        radii: gpui::Corners<f32>,
        action: impl Fn(&mut Self, &mut Window, &mut Context<Self>) + 'static,
        cx: &mut Context<Self>,
    ) -> Stateful<Div> {
        self.button_on(id, label, radii, Face::Flat, action, cx)
    }

    fn button_on(
        &self,
        id: impl Into<ElementId>,
        label: impl Into<SharedString>,
        radii: gpui::Corners<f32>,
        face: Face,
        action: impl Fn(&mut Self, &mut Window, &mut Context<Self>) + 'static,
        cx: &mut Context<Self>,
    ) -> Stateful<Div> {
        let still = self.preferences.reduced_motion || cx.reduce_motion();
        self.button_base(id, label, radii)
            .when_some(
                match face {
                    Face::Solid(color) if still => Some(color),
                    Face::Solid(_) => Some(gpui::transparent_black()),
                    Face::Flat | Face::Custom => None,
                },
                Styled::bg,
            )
            .when(still, |button| button.active(|style| style.opacity(0.78)))
            .when(!still, |r| {
                r.relative().child(self.contact_on(cx, radii, face))
            })
            .on_click(cx.listener(move |this, _, window, cx| {
                if !this.busy
                    && this.motion.accepts_tap()
                    && this.epoch == EPOCH.load(Ordering::Acquire)
                {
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
        let text = text.into();
        let face = Face::Solid(self.colors.fg);
        self.button_on(id, text.clone(), BUTTON_RADII, face, action, cx)
            .text_color(self.colors.bg)
            .px_3()
            .child(text)
    }
    fn primary_when(
        &self,
        enabled: bool,
        id: &'static str,
        label: &'static str,
        action: impl Fn(&mut Self, &mut Window, &mut Context<Self>) + 'static,
        cx: &mut Context<Self>,
    ) -> Stateful<Div> {
        if enabled {
            return self.primary(id, label, action, cx);
        }
        // A disabled action must not respond to taps, including press feedback.
        self.button_base(id, label, BUTTON_RADII)
            .px_3()
            .text_color(self.colors.muted)
            .aria_disabled(true)
            .child(label)
    }

    fn return_to_vault(&mut self, cx: &mut Context<Self>) {
        self.clear_page_inputs();
        self.menu = None;
        self.page = Page::Home;
        self.refresh_list(cx);
    }

    fn home(&mut self, cx: &mut Context<Self>) {
        self.clear_inputs();
        self.menu = None;
        self.page = Page::Home;
        self.unfiltered = None;
        self.refresh_list(cx);
    }
    fn refresh_list(&mut self, cx: &mut Context<Self>) {
        // After a large import the first list takes a moment. Do not call it empty.
        if self.items.is_empty() && !self.busy {
            self.list = home::List::Loading;
        }
        self.request(Request::Items, cx, |this, response, _, cx| {
            if let Response::Items { items } = response {
                this.items = items;
                this.list = home::List::Ready;
                if this.restore_edits(cx) {
                    return;
                }
                if let Some(id) = this.resume_item.take()
                    && this.items.iter().any(|item| item.id == id)
                {
                    this.open_item(id, cx);
                }
            }
        });
    }
}

// GPUI reuses a child's last frame when it changes while its parent draws.
// A new id redraws the field at once, so a hidden secret never lingers.
fn look(input: &SecretInputState) -> usize {
    usize::from(input.is_masked()) | usize::from(input.is_bare()) << 1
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
            Page::Devices(view) => self.device_list(view, cx),
            Page::Pairing { view, matched } => self.pairing_screen(view, *matched, cx),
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
            #[cfg(target_os = "android")]
            native::page_color(self.colors.bg, dark);
        }
    }

    fn page_header(&self, page: &Page, cx: &mut Context<Self>) -> Option<Div> {
        let title = match page {
            Page::Home | Page::Item(_) | Page::Devices(_) | Page::More => {
                return Some(self.header(page, cx));
            }
            Page::Settings(settings) => settings.title(),
            Page::Activity(_) => "Activity",
            Page::Transfer(page) => page.title(),
            Page::Pairing { view, .. } => devices::pairing_title(view)?,
            Page::Autofill => return self.autofill_header(cx),
            Page::Starting | Page::Access => return None,
        };
        Some(self.back_header(title, cx))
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
                    .say("FactorSeal"),
            )
            .child(
                div()
                    .id("seal")
                    .when(self.preferences.reduced_motion || cx.reduce_motion(), |d| {
                        d.active(|s| s.opacity(0.7))
                    })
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
                .say(title),
        )
    }
    /// The tabs have room of their own. An item page ends at the Undo bar.
    fn undo_margin(&self) -> gpui::Pixels {
        px(if matches!(self.page, Page::Home) {
            8.
        } else {
            16.
        })
    }
    fn undo(&self, cx: &mut Context<Self>) -> Option<Div> {
        let (undo, _) = self.undo?;
        let label = match (undo, &self.page) {
            (Undo::Delete, Page::Home) => "Item deleted",
            (Undo::Edit, Page::Home) => "Item saved",
            (Undo::Edit, Page::Item(page)) if !page.editing => "Item saved",
            _ => return None,
        };
        let bar = div()
            .flex()
            .h(px(48.))
            .mx_4()
            .mb(self.undo_margin())
            .px_4()
            .items_center()
            .justify_between()
            .rounded_xl()
            .bg(self.colors.panel)
            .say(label)
            .child(self.button(
                "undo",
                "Undo",
                |this, _, cx| {
                    this.request(Request::Restore, cx, |this, response, _, cx| {
                        this.undo = None;
                        if let Response::Saved { id, .. } = response {
                            this.note_write(&id);
                            this.open_item(id, cx);
                        }
                    });
                },
                cx,
            ));
        Some(bar)
    }
    // Keep a single, stationary Up target. The same route handles the system gesture.
    fn back_header(&self, title: &'static str, cx: &mut Context<Self>) -> Div {
        div()
            .flex()
            .flex_none()
            .mt_3()
            .px_3()
            .min_h(px(56.))
            .items_center()
            .gap_1()
            .child(self.icon_button(
                "back",
                "Back",
                controls::BACK,
                |this, window, cx| {
                    window.blur(cx);
                    this.handle(Event::Back, window, cx);
                },
                cx,
            ))
            .child(div().text_xl().font_weight(FontWeight::SEMIBOLD).say(title))
    }
    fn tab_icon(&self, index: usize, icon: &'static [u8], fill: f32) -> Div {
        let scale = 1. - 0.1 * self.motion.squeeze(&("tab", index).into());
        let layer = |data: &'static [u8], ink, alpha| {
            svg()
                .absolute()
                .inset_0()
                .data(data)
                .size_full()
                .with_transformation(gpui::Transformation::scale(gpui::size(scale, scale)))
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
                    .when(self.preferences.reduced_motion || cx.reduce_motion(), |d| {
                        d.active(|s| s.opacity(0.7))
                    })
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
                        |r| {
                            let radii = gpui::Corners::all(0.75);
                            r.relative().child(self.contact_on(cx, radii, Face::Flat))
                        },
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
                                    this.clear_page_inputs();
                                    this.page = Page::More;
                                }
                            }
                        }
                        cx.notify();
                    })),
            );
        }
        bar.items_center()
    }
}
impl Mobile {
    // GPUI keeps a single Android text editor across focus changes. Only send
    // the action and keyboard layout to the host, never the field contents.
    #[cfg(target_os = "android")]
    fn sync_editor(&mut self, window: &Window, cx: &App) {
        use native::EditorHint;
        let Some((key, input)) = self
            .inputs
            .iter()
            .find(|(_, input)| input.focus_handle(cx).is_focused(window))
        else {
            self.editor = None;
            return;
        };
        let hint = if input.read(cx).is_multiline() {
            EditorHint::Newline
        } else if matches!(key.as_str(), "search" | "import-query" | "autofill-search") {
            EditorHint::Search
        } else if matches!(&self.page, Page::Item(page) if page.numeric_input(key)) {
            EditorHint::NumericNext
        } else if self.next_key(key).is_some() {
            EditorHint::Next
        } else {
            EditorHint::Done
        };
        let editor = (input.entity_id(), hint);
        if self.editor != Some(editor) {
            // Android Back can hide the IME without clearing GPUI focus.
            // GPUI reopens it on a retap of the same field, but a direct
            // handoff between two fields sends no platform FocusGained.
            let reopen =
                self.keyboard == px(0.) && self.editor.is_some_and(|(id, _)| id != editor.0);
            self.editor = Some(editor);
            native::editor_hint(hint, reopen);
        }
    }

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
fn reveal_field(input: AnyElement, scroll: ScrollHandle, is_label: bool) -> AnyElement {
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
    fn sync_back_target(&self, vault: bool, cx: &App) {
        let nested = self.has_sheet()
            || matches!(self.page, Page::Home) && self.searching(cx)
            || self.setup_mode.is_some()
            || self.unlock_step == UnlockStep::Password
            || vault && !matches!(self.page, Page::Home);
        if NESTED.swap(nested, Ordering::AcqRel) != nested {
            #[cfg(target_os = "android")]
            native::sync_back_target();
        }
    }

    fn restore_tab_scroll(&mut self, cx: &App) {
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
        if matches!(self.page, Page::Home) {
            match (self.searching(cx), self.unfiltered.is_some()) {
                (true, false) => self.unfiltered = Some(std::mem::take(&mut self.scroll)),
                (false, true) => self.scroll = self.unfiltered.take().unwrap_or_default(),
                _ => {}
            }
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

    fn discard_sheet(
        &self,
        question: impl Into<SharedString>,
        discard: &'static str,
        keep: &'static str,
        confirm: impl Fn(&mut Self, &mut Context<Self>) + 'static,
        cx: &mut Context<Self>,
    ) -> Stateful<Div> {
        let sheet = div()
            .id("discard-sheet")
            .occlude()
            .flex()
            .flex_col()
            .w_full()
            .max_h(gpui::relative(0.9))
            .overflow_y_scroll()
            .restrict_scroll_to_axis()
            .bg(self.colors.bg)
            .rounded_t_2xl()
            .px_4()
            .pb_4()
            .gap_2()
            .child(self.grip(cx))
            .child(
                div()
                    .text_xl()
                    .font_weight(FontWeight::SEMIBOLD)
                    .say(question),
            )
            .child(
                self.button("discard", discard, move |this, _, cx| confirm(this, cx), cx)
                    .text_color(self.colors.red),
            )
            .child(self.quiet("keep", keep, |this, _, cx| this.dismiss_sheet(cx), cx));
        self.sheet(sheet, cx)
    }

    fn finish_dismiss(&mut self, cx: &mut Context<Self>) {
        self.quick = None;
        if matches!(self.menu, Some(Menu::Device(_))) {
            self.notice = None;
        }
        self.menu = None;
        self.inputs.remove("device-name");
        self.inputs.remove("pairing-ticket");
        self.inputs.remove("pending-label");
        self.inputs.remove("pending-value");
        if let Page::Item(page) = &mut self.page {
            let return_to_item = page.picker.as_ref().is_some_and(|p| p.from_detail);
            page.dismiss_actions();
            if return_to_item {
                self.leave_item(cx);
            }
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
                if page.picker.is_some()
                    && let Some(kind) = page.pending_field.clone() =>
            {
                Some(self.new_field_sheet(&kind, window, cx))
            }
            _ if self.menu == Some(Menu::New) => Some(self.new_sheet(cx)),
            Page::Item(page) if page.picker.is_some() => Some(self.field_picker(page, cx)),
            Page::Item(page) if page.has_actions() || self.menu == Some(Menu::Item) => {
                Some(self.item_menu(page, cx))
            }
            Page::Transfer(page) if self.menu == Some(Menu::ReplaceImport) => {
                Some(self.confirm_replacements(page, cx))
            }
            Page::Transfer(_) if self.menu == Some(Menu::DiscardReview) => {
                Some(self.discard_sheet(
                    "Discard import choices?",
                    "Discard choices",
                    "Keep reviewing",
                    Self::cancel_review,
                    cx,
                ))
            }
            Page::Transfer(page) if self.menu == Some(Menu::Format) => {
                Some(self.format_picker(page, cx))
            }
            Page::Devices(_) if let Some(Menu::Device(form)) = self.menu => {
                Some(self.device_sheet(form, window, cx))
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
        } else if vault && let Some((text, away)) = self.toast(window, cx) {
            let offset = if matches!(self.page, Page::Home | Page::More | Page::Devices(_)) {
                82.
            } else if matches!(&self.page, Page::Item(page) if page.editing)
                || matches!(self.page, Page::Transfer(_))
            {
                90.
            } else {
                16.
            };
            // Stay clear of the Undo bar.
            let offset = if self.undo(cx).is_some() {
                offset + 56.
            } else {
                offset
            };
            screen = screen.child(
                div()
                    .id("message")
                    .role(Role::Status)
                    .aria_live(Live::Polite)
                    .aria_label(text.clone())
                    .absolute()
                    .when(
                        self.notice.is_none(),
                        StatefulInteractiveElement::aria_hidden,
                    )
                    .bottom(insets.bottom + px(offset - 20. * away))
                    .opacity(1. - away)
                    .left_4()
                    .right_4()
                    .rounded_xl()
                    .px_4()
                    .py_3()
                    .text_center()
                    .text_sm()
                    .bg(self.colors.fg)
                    .text_color(self.colors.bg)
                    .child(text),
            );
        }
        screen
    }
}

// In rems, like every radius that touch feedback has to follow.
const BUTTON_RADII: gpui::Corners<f32> = gpui::Corners {
    top_left: 0.75,
    top_right: 0.75,
    bottom_left: 0.75,
    bottom_right: 0.75,
};

impl Render for Mobile {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        if self.epoch != EPOCH.load(Ordering::Acquire) {
            self.reset(cx);
        }
        controls::begin_frame();
        self.step_back_gesture(window, cx);
        self.update_colors(window, cx);
        self.restore_tab_scroll(cx);
        self.sync_generator();
        let vault = self.unsealed();
        self.sync_back_target(vault, cx);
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
        // Screen readers must not reach the page behind an open sheet.
        let covered = self.has_sheet();
        let layer = |id: &'static str, part: Div| {
            part.id(id)
                .when(covered, StatefulInteractiveElement::aria_hidden)
        };
        if vault && let Some(header) = self.page_header(&self.page, cx) {
            screen = screen.child(layer("header", header));
        } else if matches!(self.page, Page::Access) && self.setup_mode.is_some() {
            screen = screen.child(self.setup_back(cx));
        }
        let slide = self.animate(window, cx);
        let edge = self.edge_offset(window);
        let content = self
            .page_content(window, cx)
            .relative()
            .top(px(edge))
            .left(px(if self.motion.in_place {
                0.
            } else {
                26. * slide
            }))
            .opacity(1. - (if self.motion.in_place { 0.5 } else { 0.36 }) * slide.abs());
        self.viewport_height = self.available_height(window);
        screen = screen.child(
            div()
                .id("content")
                .when(covered, StatefulInteractiveElement::aria_hidden)
                .track_scroll(&self.scroll)
                .flex_1()
                .min_h_0()
                .overflow_y_scroll()
                .restrict_scroll_to_axis()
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
        let undo = self.undo(cx);
        let space = self.undo_space(undo.is_some(), window, cx);
        if space > 0. {
            screen = screen.child(
                layer("undo-bar", div())
                    .flex_none()
                    .h((px(48.) + self.undo_margin()) * space)
                    .overflow_hidden()
                    .opacity(space)
                    .children(undo),
            );
        }
        if let Some(action) = footer {
            screen = screen.child(layer("footer", action.opacity(1. - slide.abs())));
        }
        if matches!(self.page, Page::Home | Page::Devices(_) | Page::More) {
            screen = screen.child(layer("tabs", self.navigation(&self.page, slide, cx)));
        }
        screen = self.overlays(screen, window, vault, cx);
        screen = self.back_layers(screen, window, cx);
        screen = screen.child(Self::watch_gestures(cx));
        #[cfg(target_os = "android")]
        self.sync_editor(window, cx);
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
    use super::{Duration, Lease, Scan, SealClock, cancel_scan, scan_frame};

    #[test]
    fn a_cancelled_scan_drops_the_frame_being_read() {
        assert!(!scan_frame(|| Scan::Nothing));
        assert!(!scan_frame(|| {
            cancel_scan();
            Scan::Unsupported
        }));
        assert!(scan_frame(|| Scan::Unsupported));
    }

    #[test]
    fn active_input_cannot_extend_the_absolute_lease() {
        let lease = Lease {
            idle_seconds: 60,
            maximum_seconds: 900,
        };
        let seconds = Duration::from_secs;
        let clock = |idle, open, absolute, now| {
            SealClock::new(lease, seconds(idle), seconds(open), absolute, now)
        };
        assert_eq!(clock(59, 899, Some(100), 99).seconds(), 1);
        assert_eq!(clock(60, 60, None, 0).seconds(), 0);
        assert_eq!(clock(0, 900, None, 0).seconds(), 0);
        assert_eq!(clock(0, 0, Some(100), 100).seconds(), 0);
        assert_eq!(clock(0, 0, Some(90), 100).seconds(), 0);
    }

    #[test]
    fn the_editor_warns_before_either_save_window() {
        let lease = Lease {
            idle_seconds: 60,
            maximum_seconds: 900,
        };
        let at = |idle, open, end| {
            SealClock::new(
                lease,
                Duration::from_secs(idle),
                Duration::from_secs(open),
                end,
                100,
            )
        };
        assert_eq!(at(0, 0, None).warning(), None);
        assert_eq!(at(40, 40, None).warning(), Some(20));
        assert!(!at(40, 40, None).save_due());
        assert!(at(57, 57, None).save_due());
        assert_eq!(at(0, 883, Some(120)).warning(), Some(17));
        assert_eq!(at(0, 0, Some(108)).warning(), Some(8));
        assert!(at(0, 0, Some(108)).save_due());
    }
}
