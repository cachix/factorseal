//! A separate, compact review window for a pending system-keyring lookup.
use super::activity::{application_name, visible_text};
use super::*;
use gpui::Pixels;
use gpui_component::kbd::Kbd;

const DEFAULT_HEIGHT_REMS: f32 = 37.;

#[derive(Default)]
struct AccessWindow {
    current: Option<(AnyWindowHandle, gpui::Entity<AccessView>)>,
    layered: bool,
    opening: Option<approval_window::Opening>,
    pending: Vec<AccessEvent>,
}
impl Global for AccessWindow {}

struct InputEditor {
    value: gpui::Entity<SecretInputState>,
    initialized: bool,
    focused: bool,
}

#[derive(Default)]
struct RequestDetails {
    expanded: bool,
    clipped: bool,
    scroll: ScrollHandle,
}

impl RequestDetails {
    fn needs_expansion(&self) -> bool {
        self.clipped && !self.expanded
    }
}

#[allow(clippy::struct_excessive_bools)]
struct AccessView {
    runtime: Arc<DesktopRuntime>,
    snapshot: Snapshot,
    requests: Vec<SecretServiceAccessRequest>,
    inputs: Vec<SecretServiceInputRequest>,
    editor: InputEditor,
    explicit_unlock: bool,
    unlocks: Vec<(SecretServiceAccessContext, Vec<String>)>,
    grants: Vec<factorseal::Permission>,
    reviewed_grants: Vec<factorseal::Permission>,
    approving: bool,
    reviewing: bool,
    // The person's pick; `None` until they click one. See `grant_choice`.
    choice: Option<GrantChoice>,
    details: RequestDetails,
    requested_size: Option<gpui::Size<Pixels>>,
    expired: bool,
    password: gpui::Entity<SecretInputState>,
    group: Option<factorseal::UnlockGroup>,
    error: Option<String>,
    _submit: Subscription,
    _secret_submit: Subscription,
}

pub(super) fn setup(receiver: async_channel::Receiver<AccessEvent>, cx: &mut App) {
    cx.set_global(AccessWindow::default());
    watch_permissions(cx);
    cx.spawn(async move |cx| {
        loop {
            cx.background_executor()
                .timer(std::time::Duration::from_millis(500))
                .await;
            cx.update(|cx| {
                if let Some((_, view)) = cx.global::<AccessWindow>().current.clone() {
                    let expired = view.update(cx, |view, cx| {
                        view.requests.retain(|request| !request.is_expired());
                        view.prune_inputs(cx);
                        if view.requests.is_empty() && view.inputs.is_empty() {
                            view.reviewing = false;
                        }
                        cx.notify();
                        view.requests.is_empty()
                            && view.inputs.is_empty()
                            && view.grants.is_empty()
                            && !view.explicit_unlock
                            && !view.approving
                            && !view.reviewing
                            && !view.expired
                    });
                    if expired {
                        close(cx);
                    }
                }
            });
        }
    })
    .detach();
    cx.spawn(async move |cx| {
        while let Ok(event) = receiver.recv().await {
            cx.update(|cx| open(event, cx));
        }
    })
    .detach();
}

fn watch_permissions(cx: &mut App) {
    cx.spawn(async move |cx| {
        let mut generation = None;
        let mut after_revision = None;
        loop {
            let state = cx.update(|cx| {
                let desktop = cx.global::<DesktopWindow>();
                match &desktop.snapshot {
                    Snapshot::Unsealed { metadata, .. } => Some((
                        Arc::clone(&cx.global::<RuntimeGlobal>().0),
                        metadata.clone(),
                        desktop.refresh_generation,
                    )),
                    _ => None,
                }
            });
            let Some((runtime, metadata, current_generation)) = state else {
                generation = None;
                after_revision = None;
                cx.background_executor()
                    .timer(std::time::Duration::from_millis(500))
                    .await;
                continue;
            };
            if generation != Some(current_generation) {
                generation = Some(current_generation);
                after_revision = None;
            }
            let result = crate::platform::unblock(move || {
                runtime.watch_permissions(&metadata, after_revision)
            })
            .await;
            if let Ok((revision, permissions)) = result {
                let accepted = cx.update(|cx| {
                    // A seal, another unlock or a refresh supersedes this wait.
                    if !cx.global::<DesktopStatus>().unsealed
                        || cx.global::<DesktopWindow>().refresh_generation != current_generation
                    {
                        return false;
                    }
                    if after_revision == Some(revision) {
                        return true;
                    }
                    if let Snapshot::Unsealed { contents, .. } =
                        &mut cx.global_mut::<DesktopWindow>().snapshot
                    {
                        contents.permissions.clone_from(&permissions);
                        contents.permissions_loading = false;
                        contents.permissions_error = None;
                    }
                    let holder = Arc::clone(&cx.global::<DesktopWindow>().view);
                    if let Ok(holder) = holder.lock()
                        && let Some(view) = holder.as_ref()
                    {
                        view.update(cx, |view, cx| {
                            if let Snapshot::Unsealed { contents, .. } = &mut view.snapshot
                                && (contents.permissions != permissions
                                    || contents.permissions_loading
                                    || contents.permissions_error.is_some())
                            {
                                contents.permissions.clone_from(&permissions);
                                contents.permissions_loading = false;
                                contents.permissions_error = None;
                                cx.notify();
                            }
                        });
                    }
                    show_pending(&permissions, cx);
                    true
                });
                after_revision = accepted.then_some(revision);
            } else {
                // Retry a fresh, complete inventory after a seal, transport
                // failure or a concurrent mutation between permission pages.
                after_revision = None;
                cx.background_executor()
                    .timer(std::time::Duration::from_millis(500))
                    .await;
            }
        }
    })
    .detach();
}

fn show_pending(permissions: &[factorseal::Permission], cx: &mut App) {
    let pending: Vec<_> = permissions
        .iter()
        .filter(|permission| awaited(permission))
        .cloned()
        .collect();
    if let Some((_, view)) = cx.global::<AccessWindow>().current.clone() {
        view.update(cx, |view, cx| {
            let expired = !view.approving
                && pending.is_empty()
                && (view.expired || stopped_waiting(&view.grants, permissions));
            if expired && !view.expired {
                view.password.update(cx, SecretInputState::clear);
            }
            view.expired = expired;
            view.grants = pending;
            cx.notify();
        });
    } else if !pending.is_empty() {
        open(AccessEvent::Permissions(pending), cx);
    }
}

pub(super) fn is_open(cx: &App) -> bool {
    cx.try_global::<AccessWindow>()
        .is_some_and(|state| state.current.is_some() || !state.pending.is_empty())
}

fn close(cx: &mut App) {
    let state = cx.global_mut::<AccessWindow>();
    state.opening = None;
    state.pending.clear();
    if let Some((handle, view)) = cx.global_mut::<AccessWindow>().current.take() {
        let denial = view.update(cx, |view, cx| {
            view.requests.clear();
            view.inputs.clear();
            view.editor.value.update(cx, SecretInputState::clear);
            view.password.update(cx, SecretInputState::clear);
            (
                Arc::clone(&view.runtime),
                view.snapshot.metadata().cloned(),
                std::mem::take(&mut view.grants),
            )
        });
        if let (runtime, Some(metadata), grants) = denial {
            cx.spawn(async move |_| {
                crate::platform::unblock(move || {
                    for grant in grants {
                        let _ = runtime.deny_permission(&metadata, grant.id);
                    }
                })
                .await;
            })
            .detach();
        }
        let _ = handle.update(cx, |_, window, _| window.remove_window());
    }
}

pub(super) fn update(snapshot: &Snapshot, cx: &mut App) {
    let Some((_, view)) = cx
        .try_global::<AccessWindow>()
        .and_then(|state| state.current.clone())
    else {
        return;
    };
    let done = view.update(cx, |view, cx| {
        if matches!(view.snapshot, Snapshot::Unsealed { .. })
            && matches!(snapshot, Snapshot::Sealed { .. })
        {
            return true;
        }
        view.snapshot = snapshot.clone();
        view.error = match snapshot {
            Snapshot::Sealed { error, .. } | Snapshot::Unsealed { error, .. } => error.clone(),
            Snapshot::Error(error) => Some(error.clone()),
            _ => None,
        };
        cx.notify();
        matches!(snapshot, Snapshot::Unsealed { .. })
            && view.grants.is_empty()
            && view.inputs.is_empty()
            && !view.approving
            && !view.reviewing
            && !view.expired
            && !view
                .requests
                .iter()
                .any(SecretServiceAccessRequest::is_pending)
    });
    if done {
        close(cx);
    }
}

#[allow(clippy::too_many_lines)]
fn open(event: AccessEvent, cx: &mut App) {
    if cx.global::<AccessWindow>().opening.is_some() {
        cx.global_mut::<AccessWindow>().pending.push(event);
        return;
    }
    if let AccessEvent::Finished(context) = event {
        if let Some((_, view)) = cx.global::<AccessWindow>().current.clone() {
            let done = view.update(cx, |view, _| {
                view.requests.retain(|request| {
                    let same = same_request(&request.context, &context);
                    !same
                });
                view.reviewing
                    && view.requests.is_empty()
                    && view.inputs.is_empty()
                    && view.grants.is_empty()
                    && !view.approving
            });
            if done {
                close(cx);
            }
        }
        return;
    }
    if let Some((handle, view)) = cx.global::<AccessWindow>().current.clone() {
        view.update(cx, |view, cx| {
            view.add(event);
            cx.notify();
        });
        let layered = cx.global::<AccessWindow>().layered;
        let _ = handle.update(cx, |_, window, _| {
            // Layer surfaces already stay above the desktop and retain keyboard focus.
            if layered {
                return;
            }
            window.activate_window();
        });
        return;
    }
    cx.global_mut::<AccessWindow>().pending.push(event);
    let build = |layered, window: &mut Window, cx: &mut App| {
        let runtime = Arc::clone(&cx.global::<RuntimeGlobal>().0);
        let snapshot = cx.global::<DesktopWindow>().snapshot.clone();
        let state = cx.global_mut::<AccessWindow>();
        let pending = std::mem::take(&mut state.pending);
        state.layered = layered;
        state.opening = None;
        window.on_window_should_close(cx, |_, cx| {
            if approval_in_progress(cx) {
                return false;
            }
            cx.defer(|cx| {
                close(cx);
                dismiss_secret_service_prompts(cx);
            });
            false
        });
        let view = cx.new(|cx| {
            let password = cx.new(|cx| SecretInputState::new(window, cx).bare());
            password.update(cx, |input, cx| input.focus(window, cx));
            let submit = cx.subscribe_in(
                &password,
                window,
                |view: &mut AccessView, _, event: &InputEvent, window, cx| {
                    if matches!(
                        event,
                        InputEvent::PressEnter {
                            secondary: false,
                            ..
                        }
                    ) {
                        view.allow(window, cx);
                    }
                },
            );
            let secret = cx.new(|cx| SecretInputState::new(window, cx));
            let secret_submit = cx.subscribe_in(
                &secret,
                window,
                |view: &mut AccessView, _, event: &InputEvent, window, cx| {
                    if matches!(
                        event,
                        InputEvent::PressEnter {
                            secondary: false,
                            ..
                        }
                    ) {
                        view.allow(window, cx);
                    }
                },
            );
            let group = snapshot
                .metadata()
                .map(|metadata| metadata.preferred_unlock_group().clone());
            let mut view = AccessView {
                runtime: Arc::clone(&runtime),
                snapshot: snapshot.clone(),
                password,
                editor: InputEditor {
                    value: secret,
                    initialized: false,
                    focused: false,
                },
                inputs: Vec::new(),
                group,
                requests: Vec::new(),
                explicit_unlock: false,
                unlocks: Vec::new(),
                grants: Vec::new(),
                reviewed_grants: Vec::new(),
                approving: false,
                reviewing: false,
                choice: None,
                details: RequestDetails::default(),
                requested_size: None,
                expired: false,
                error: None,
                _submit: submit,
                _secret_submit: secret_submit,
            };
            let mut events = pending.into_iter();
            view.add(events.next().expect("an access event started the window"));
            // Replay subsequent events in order, including cancellations.
            App::defer(cx, move |cx| {
                for event in events {
                    open(event, cx);
                }
            });
            view
        });
        cx.global_mut::<AccessWindow>().current = Some((window.window_handle(), view.clone()));
        cx.new(|cx| Root::new(view, window, cx))
    };
    cx.global_mut::<AccessWindow>().opening = Some(approval_window::open(
        window_options,
        build,
        |error, cx| {
            eprintln!("FactorSeal: could not open access window: {error}");
            close(cx);
        },
        cx,
    ));
}

fn window_options(layered: bool, cx: &App) -> WindowOptions {
    super::approval_window::options(
        layered,
        "Secret access · FactorSeal",
        "dev.factorseal.Access",
        gpui::size(
            crate::appearance::rem_size(cx) * 31.25,
            crate::appearance::rem_size(cx) * DEFAULT_HEIGHT_REMS,
        ),
        cx,
    )
}

fn available_content_height(window: &Window, cx: &App) -> Option<Pixels> {
    let display = window.display(cx).or_else(|| cx.primary_display())?;
    let area = display.visible_bounds();
    let frame = window.bounds();
    let decorations = (frame.size.height - window.viewport_size().height).max(px(0.));
    let available = if cx.global::<AccessWindow>().layered {
        // The compositor centers layer-shell windows after resizing.
        area.size.height
    } else if cfg!(target_os = "macos") {
        let above = frame.top() - area.top();
        let below = area.bottom() - frame.bottom();
        frame.size.height + above.min(below).max(px(0.))
    } else {
        area.bottom() - frame.top().max(area.top())
    };
    let limit = available.min(area.size.height) - decorations;
    Some(limit.floor().max(px(1.)))
}

fn approval_in_progress(cx: &App) -> bool {
    cx.global::<AccessWindow>()
        .current
        .as_ref()
        .is_some_and(|(_, view)| view.read(cx).approving)
}

fn deny(cx: &mut App) {
    if approval_in_progress(cx) {
        return;
    }
    if let Some((_, view)) = cx.global::<AccessWindow>().current.clone() {
        view.update(cx, |view, _| {
            for request in &mut view.requests {
                request.deny();
            }
            for request in &mut view.inputs {
                request.deny();
            }
        });
    }
    close(cx);
    dismiss_secret_service_prompts(cx);
}

impl AccessView {
    fn prune_inputs(&mut self, cx: &mut Context<Self>) -> bool {
        let changed = prune_queue(&mut self.inputs, SecretServiceInputRequest::is_expired);
        if changed {
            self.editor.value.update(cx, SecretInputState::clear);
            self.editor.initialized = false;
            self.editor.focused = false;
            cx.notify();
        }
        changed
    }

    fn add(&mut self, event: AccessEvent) {
        match event {
            AccessEvent::Finished(_) => unreachable!("completion does not open a popup"),
            AccessEvent::Request(request) => self.requests.push(request),
            AccessEvent::Input(request) => self.inputs.push(request),
            AccessEvent::Unlock { context, objects } => {
                self.explicit_unlock = true;
                self.unlocks.push((context, objects));
            }
            AccessEvent::Permissions(grants) => {
                self.expired = false;
                for grant in grants {
                    if !self.grants.iter().any(|existing| existing.id == grant.id) {
                        self.grants.push(grant);
                    }
                }
            }
        }
    }

    fn grant(&mut self, cx: &mut Context<Self>) {
        let grants = reviewed_pending(&self.reviewed_grants, &self.grants);
        if grants.is_empty() {
            return;
        }
        let (duration, single_use) = grant_choice(&grants, self.choice).lifetime();
        if single_use && !single_write_allowed(&grants) {
            self.error = Some("The requests changed. Choose how long to allow access.".to_owned());
            cx.notify();
            return;
        }
        let Some(metadata) = self.snapshot.metadata().cloned() else {
            return;
        };
        let group = self
            .group
            .clone()
            .unwrap_or_else(|| metadata.preferred_unlock_group().clone());
        let password = self.password.read(cx).value();
        if group.requires(factorseal::UnlockFactorKind::Password) && password.is_empty() {
            self.error = Some("Enter your password to authorize this grant.".to_owned());
            cx.notify();
            return;
        }
        let password = Zeroizing::new(password.as_bytes().to_vec());
        self.password.update(cx, SecretInputState::clear);
        let runtime = Arc::clone(&self.runtime);
        let ids: Vec<_> = grants.iter().map(|grant| grant.id.clone()).collect();
        self.approving = true;
        self.error = None;
        cx.spawn(async move |this, cx| {
            let result = crate::platform::unblock(move || {
                runtime
                    .approve_permissions(&metadata, &grants, group, password, duration, single_use)
            })
            .await;
            let _ = this.update(cx, |view, cx| {
                view.approving = false;
                match result {
                    Ok(()) => {
                        view.grants.retain(|grant| !ids.contains(&grant.id));
                        if view.grants.is_empty()
                            && view.inputs.is_empty()
                            && !view
                                .requests
                                .iter()
                                .any(SecretServiceAccessRequest::is_pending)
                        {
                            cx.defer(close);
                        }
                    }
                    Err(error) => view.error = Some(error),
                }
                cx.notify();
            });
        })
        .detach();
        cx.notify();
    }

    fn allow(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.approving
            || matches!(self.snapshot, Snapshot::Unlocking { .. })
            || self.details.needs_expansion()
        {
            return;
        }
        if self.prune_inputs(cx) {
            // A newly selected request must be rendered before it can be saved.
            return;
        }
        if !self.inputs.is_empty() && matches!(self.snapshot, Snapshot::Unsealed { .. }) {
            if !self.editor.initialized || self.editor.value.read(cx).allocation_failed() {
                return;
            }
            let value = self.editor.value.read(cx).value();
            match factorseal::WireSecret::new(value.as_bytes().to_vec()) {
                Ok(value) => {
                    let mut request = self.inputs.remove(0);
                    request.save(value);
                    self.editor.value.update(cx, SecretInputState::clear);
                    self.password.update(cx, SecretInputState::clear);
                    self.editor.initialized = false;
                    self.editor.focused = false;
                    if self.inputs.is_empty()
                        && self.grants.is_empty()
                        && !self
                            .requests
                            .iter()
                            .any(SecretServiceAccessRequest::is_pending)
                    {
                        cx.defer(close);
                    }
                }
                Err(error) => self.error = Some(error.to_string()),
            }
            cx.notify();
            return;
        }
        if !self.grants.is_empty() && matches!(self.snapshot, Snapshot::Unsealed { .. }) {
            self.grant(cx);
            return;
        }
        if let Snapshot::Sealed { metadata, .. } = &self.snapshot {
            let metadata = metadata.clone();
            let group = self
                .group
                .clone()
                .unwrap_or_else(|| metadata.preferred_unlock_group().clone());
            let password = self.password.read(cx).value();
            if group.requires(factorseal::UnlockFactorKind::Password) && password.is_empty() {
                self.error = Some("Enter your FactorSeal password.".to_owned());
                cx.notify();
                return;
            }
            let password = if group.requires(factorseal::UnlockFactorKind::Password) {
                Zeroizing::new(password.as_bytes().to_vec())
            } else {
                Zeroizing::new(Vec::new())
            };
            self.reviewing = !self.requests.is_empty() || !self.inputs.is_empty();
            if let Err(error) = self
                .runtime
                .unlock(metadata.clone(), group.clone(), password)
            {
                self.error = Some(error.to_owned());
                cx.notify();
                return;
            }
            self.snapshot = Snapshot::Unlocking {
                metadata,
                group,
                step: UnlockStep::default(),
            };
        } else if !matches!(self.snapshot, Snapshot::Unsealed { .. }) {
            return;
        }
        for request in &mut self.requests {
            request.allow();
        }
        self.error = None;
        if matches!(self.snapshot, Snapshot::Unsealed { .. }) && !self.reviewing {
            cx.defer(close);
        }
        if !self.reviewing {
            window.blur(cx);
        }
        cx.notify();
    }
}

fn reviewed_pending<T: Clone + PartialEq>(reviewed: &[T], pending: &[T]) -> Vec<T> {
    reviewed
        .iter()
        .filter(|request| pending.contains(request))
        .cloned()
        .collect()
}

fn same_request(left: &SecretServiceAccessContext, right: &SecretServiceAccessContext) -> bool {
    if left.attributes.contains_key("factorseal_request_id")
        || right.attributes.contains_key("factorseal_request_id")
    {
        return left.process_id.is_some()
            && left.process_id == right.process_id
            && left.executable == right.executable
            && left.attributes.get("factorseal_request_id")
                == right.attributes.get("factorseal_request_id");
    }
    !left.sender.is_empty() && left.sender == right.sender && left.attributes == right.attributes
}

/// Returns whether the editor's active request changed, requiring a wipe.
fn prune_queue<T>(queue: &mut Vec<T>, expired: impl Fn(&T) -> bool) -> bool {
    let mut first = true;
    let mut active_changed = false;
    queue.retain(|request| {
        let remove = expired(request);
        if first {
            active_changed = remove;
            first = false;
        }
        !remove
    });
    active_changed
}

/// The conventional service path is a caller-supplied label, not proof of identity.
fn project_coordinates(context: &SecretServiceAccessContext) -> Option<(&str, &str, &str)> {
    let service = context.attributes.get("service")?;
    let mut parts = service.strip_prefix("secretspec/")?.splitn(3, '/');
    let (project, profile, secret) = (parts.next()?, parts.next()?, parts.next()?);
    (!project.is_empty() && !profile.is_empty() && !secret.is_empty())
        .then_some((project, profile, secret))
}

fn unlock_target_label(path: &str) -> String {
    match path {
        "/org/freedesktop/secrets/collection/factorseal"
        | "/org/freedesktop/secrets/aliases/default" => {
            "Default keyring (application did not specify an individual secret)".to_owned()
        }
        _ => format!("Locked item: {path}"),
    }
}

fn requester_label(grants: &[&factorseal::Permission]) -> Option<String> {
    single(grants.iter().map(|grant| &grant.principal)).map(|principal| {
        if grants.iter().all(|grant| is_secretspec_request(grant)) {
            "SecretSpec".to_owned()
        } else {
            visible_text(&principal.application_id)
        }
    })
}

fn header_requester(grants: &[&factorseal::Permission], other_requests: bool) -> Option<String> {
    if other_requests {
        None
    } else {
        requester_label(grants)
    }
}

const REASON_LIMIT: usize = 200;

fn display_reason(reason: &str) -> String {
    let words = visible_text(reason);
    if words.chars().count() > REASON_LIMIT {
        let cut: String = words.chars().take(REASON_LIMIT).collect();
        format!("{}…", cut.trim_end())
    } else {
        words
    }
}

const fn secretspec_scope(scope: Option<factorseal::DocumentKind>) -> bool {
    matches!(
        scope,
        Some(
            factorseal::DocumentKind::SecretSpecProviderCache
                | factorseal::DocumentKind::SecretSpecProject
        )
    )
}

fn grant_secret_name(
    grant: &factorseal::Permission,
    entries: &[factorseal::VaultEntryMetadata],
) -> Option<String> {
    let (factorseal::PermissionTarget::Entry { address, .. }
    | factorseal::PermissionTarget::ProjectEntry { address, .. }) = grant.target.as_deref()?
    else {
        return None;
    };
    if let factorseal::SecretAddress::SecretSpec { address } = address {
        if let factorseal::SecretSpecAddress::Convention { profile, key, .. } = address
            && grant.application.profile.as_ref() == Some(profile)
        {
            return Some(visible_text(key));
        }
        return entry_access::entry_label(grant).map(|label| visible_text(&label));
    }
    entries
        .iter()
        .find(|entry| grant.applies_to_entry(entry))
        .and_then(|entry| entry.display_name.as_deref())
        .map(visible_text)
        .filter(|name| !name.is_empty())
}

fn keyring_lookup(grant: &factorseal::Permission) -> Option<String> {
    (grant.scope == Some(factorseal::DocumentKind::LinuxSecretService))
        .then(|| grant.application.project.as_deref()?.split_once('/'))
        .flatten()
        .map(|(_, value)| visible_text(value))
        .filter(|value| !value.is_empty())
}

fn grant_folder(grant: &factorseal::Permission) -> Option<&str> {
    let target_folder = match grant.target.as_deref() {
        Some(
            factorseal::PermissionTarget::ProjectEntry { base_dir, .. }
            | factorseal::PermissionTarget::Project { base_dir, .. },
        ) => base_dir.as_deref(),
        _ => None,
    };
    target_folder.or(grant.application.base_dir.as_deref())
}

fn quoted_reasons(reasons: &[String]) -> Option<String> {
    let quoted: Vec<_> = reasons
        .iter()
        .map(|reason| display_reason(reason))
        .filter(|reason| !reason.is_empty())
        .map(|reason| format!("“{reason}”"))
        .collect();
    (!quoted.is_empty()).then(|| quoted.join(" "))
}

const fn awaited(permission: &factorseal::Permission) -> bool {
    matches!(
        permission.state,
        factorseal::PermissionState::Pending { awaited: true, .. }
    )
}

fn stopped_waiting(
    shown: &[factorseal::Permission],
    permissions: &[factorseal::Permission],
) -> bool {
    shown.iter().any(|grant| {
        permissions.iter().any(|permission| {
            permission.id == grant.id
                && matches!(
                    permission.state,
                    factorseal::PermissionState::Pending { awaited: false, .. }
                )
        })
    })
}

fn single<T: PartialEq>(values: impl IntoIterator<Item = T>) -> Option<T> {
    let mut values = values.into_iter();
    let first = values.next()?;
    values.all(|value| value == first).then_some(first)
}

fn is_secretspec_request(grant: &factorseal::Permission) -> bool {
    grant.scope == Some(factorseal::DocumentKind::SecretSpecProviderCache)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum GrantChoice {
    Once,
    Hour,
    Always,
}

impl GrantChoice {
    // The approval's duration, and whether it is single-use.
    const fn lifetime(self) -> (Option<u64>, bool) {
        match self {
            Self::Once => (None, true),
            Self::Hour => (Some(3600), false),
            Self::Always => (None, false),
        }
    }

    const fn label(self) -> &'static str {
        match self {
            Self::Once => "Once",
            Self::Hour => "1 hour",
            Self::Always => "Always",
        }
    }

    fn icon(self) -> gpui_component::Icon {
        match self {
            Self::Once => IconName::Check.into(),
            Self::Hour => Glyph::Clock.into(),
            Self::Always => IconName::RefreshCw.into(),
        }
    }
}

// The vault takes a single-use approval only for a SecretSpec write.
fn single_write_allowed(grants: &[factorseal::Permission]) -> bool {
    !grants.is_empty() && grants.iter().all(factorseal::Permission::allows_single_use)
}

fn grant_choices(grants: &[factorseal::Permission]) -> &'static [GrantChoice] {
    if single_write_allowed(grants) {
        &[GrantChoice::Once, GrantChoice::Hour, GrantChoice::Always]
    } else {
        &[GrantChoice::Hour, GrantChoice::Always]
    }
}

// A plain SecretSpec write asks for no more than that write unless the
// person picks a longer lifetime; a cache write, which SecretSpec repeats
// whenever the entry expires, defaults to an hour (see
// `Permission::defaults_to_single_use`). Keep an explicit choice even if new
// requests make it incompatible; granting then requires a fresh choice.
fn grant_choice(grants: &[factorseal::Permission], choice: Option<GrantChoice>) -> GrantChoice {
    match choice {
        Some(choice) => choice,
        None if !grants.is_empty()
            && grants
                .iter()
                .all(factorseal::Permission::defaults_to_single_use) =>
        {
            GrantChoice::Once
        }
        None => GrantChoice::Hour,
    }
}

// Outermost launcher first, e.g. `pwsh.exe → secretspec.exe`. The chain is
// declared by the caller (see
// `VaultApplicationContext::declared_launch_chain`), so it is shown as not
// verified.
fn launch_chain_label(chain: &[String]) -> Option<String> {
    (!chain.is_empty()).then(|| {
        let names: Vec<_> = chain
            .iter()
            .rev()
            .map(|executable| visible_text(&application_name(std::path::Path::new(executable))))
            .collect();
        names.join(" → ")
    })
}

#[derive(Clone, Debug, Eq, PartialEq)]
enum Word {
    Text(String),
    Program(String),
    Secret(String),
}

fn ask(lead: &str, program: String, action: &str, object: Word) -> Vec<Word> {
    vec![
        Word::Text(lead.to_owned()),
        Word::Program(program),
        Word::Text(action.to_owned()),
        object,
        Word::Text("?".to_owned()),
    ]
}

fn question_text(words: &[Word]) -> String {
    words
        .iter()
        .map(|word| match word {
            Word::Text(text) | Word::Program(text) | Word::Secret(text) => text.as_str(),
        })
        .collect::<Vec<_>>()
        .join(" ")
        .replace(" ?", "?")
}

fn secrets_word(names: &[String], unnamed: &str) -> Word {
    match names {
        [name] => Word::Secret(name.clone()),
        [] => Word::Text(unnamed.to_owned()),
        names => Word::Text(format!("{} secrets", names.len())),
    }
}

fn program_name(executable: Option<&std::path::Path>) -> String {
    executable.map_or_else(
        || "An app".to_owned(),
        |executable| visible_text(&application_name(executable)),
    )
}

fn short_path(path: &str, home: Option<&str>) -> String {
    let path = visible_text(path);
    if let Some((_, tail)) = path
        .strip_prefix("/nix/store/")
        .and_then(|rest| rest.split_once('/'))
    {
        return format!("/nix/store/…/{tail}");
    }
    match home.and_then(|home| path.strip_prefix(home)) {
        Some(rest) if rest.is_empty() || rest.starts_with('/') => format!("~{rest}"),
        _ => path,
    }
}

fn path_breaks(path: &str) -> String {
    path.split('/')
        .map(|part| {
            if part.chars().count() <= 32 {
                part.replace('-', "-\u{2060}")
            } else {
                part.to_owned()
            }
        })
        .collect::<Vec<_>>()
        .join("/\u{200B}")
}

fn home() -> Option<String> {
    std::env::var("HOME").ok().filter(|home| home.len() > 1)
}

fn profile_note(project: Option<&str>, profile: Option<&str>) -> Option<String> {
    match (project, profile) {
        (Some(project), Some(profile)) => Some(format!(
            "{}, {} profile",
            display_reason(project),
            display_reason(profile)
        )),
        (Some(project), None) => Some(display_reason(project)),
        (None, Some(profile)) => Some(format!("{} profile", display_reason(profile))),
        (None, None) => None,
    }
}

fn lookup_chips(context: &SecretServiceAccessContext) -> Vec<String> {
    context
        .attributes
        .iter()
        .filter(|(key, _)| key.as_str() != "factorseal_request_id")
        .map(|(key, value)| visible_text(&format!("{key} {value}")))
        .collect()
}

fn digest_lines(digest: &[u8; 32]) -> String {
    let hex = hex_digest(digest);
    let groups: Vec<_> = hex
        .as_bytes()
        .chunks(8)
        .map(|group| String::from_utf8_lossy(group).into_owned())
        .collect();
    format!("{}\n{}", groups[..4].join(" "), groups[4..].join(" "))
}

enum FactValue {
    Text(String),
    Path(String),
    Chips(Vec<String>),
}

struct Fact {
    icon: gpui_component::Icon,
    label: &'static str,
    value: FactValue,
    note: Option<String>,
}

impl Fact {
    fn text(
        icon: impl Into<gpui_component::Icon>,
        label: &'static str,
        value: impl Into<String>,
    ) -> Self {
        Self {
            icon: icon.into(),
            label,
            value: FactValue::Text(value.into()),
            note: None,
        }
    }

    fn path(
        icon: impl Into<gpui_component::Icon>,
        label: &'static str,
        value: impl Into<String>,
    ) -> Self {
        Self {
            icon: icon.into(),
            label,
            value: FactValue::Path(value.into()),
            note: None,
        }
    }

    fn chips(
        icon: impl Into<gpui_component::Icon>,
        label: &'static str,
        values: Vec<String>,
    ) -> Self {
        Self {
            icon: icon.into(),
            label,
            value: FactValue::Chips(values),
            note: None,
        }
    }

    fn note(mut self, note: Option<String>) -> Self {
        self.note = note;
        self
    }
}

struct Prompt {
    question: Vec<Word>,
    reason: Option<(String, String)>,
    facts: Vec<Vec<Fact>>,
    details: Vec<Fact>,
    choices: &'static [GrantChoice],
    value: bool,
    password: Option<&'static str>,
    primary: &'static str,
    deny: &'static str,
}

impl AccessView {
    fn input_prompt(&self, request: &SecretServiceInputRequest) -> Prompt {
        let context = &request.context;
        let attribute = |key: &str| context.attributes.get(key).map(String::as_str);
        let home = home();
        let secretspec = attribute("project").is_some();
        let program = if secretspec {
            "SecretSpec".to_owned()
        } else {
            program_name(context.executable.as_deref())
        };
        let secret = attribute("secret").map(visible_text);
        let folder = attribute("base_dir")
            .map(str::to_owned)
            .or_else(|| {
                context
                    .working_directory
                    .as_ref()
                    .map(|folder| folder.display().to_string())
            })
            .map(|folder| {
                Fact::path(
                    IconName::Folder,
                    "Folder",
                    short_path(&folder, home.as_deref()),
                )
            });
        let mut facts = Vec::new();
        if secretspec {
            facts.extend(secret.iter().map(|secret| {
                Fact::chips(Glyph::Key, "Secret", vec![secret.clone()])
                    .note(profile_note(attribute("project"), attribute("profile")))
            }));
        } else {
            facts.extend(context.executable.as_ref().map(|executable| {
                Fact::path(
                    IconName::SquareTerminal,
                    "Program",
                    short_path(&executable.display().to_string(), home.as_deref()),
                )
            }));
            facts.push(Fact::text(IconName::HardDrive, "Keyring", "System keyring"));
            facts.push(Fact::chips(
                IconName::Search,
                "Lookup",
                lookup_chips(context),
            ));
        }
        facts.extend(folder);
        Prompt {
            question: ask(
                "Let",
                program.clone(),
                "save",
                secret.map_or_else(|| Word::Text("a secret".to_owned()), Word::Secret),
            ),
            reason: attribute("reason")
                .and_then(|reason| quoted_reasons(&[reason.to_owned()]))
                .map(|reason| (reason, program)),
            facts: vec![facts],
            details: context_details(context, home.as_deref()),
            choices: &[],
            value: matches!(self.snapshot, Snapshot::Unsealed { .. }),
            password: None,
            primary: "Save",
            deny: "Cancel",
        }
    }

    #[allow(clippy::too_many_lines)]
    fn grant_prompt(
        &self,
        entries: &[factorseal::VaultEntryMetadata],
        other_requests: bool,
    ) -> Prompt {
        let home = home();
        let grants: Vec<_> = self.grants.iter().collect();
        let mut groups: Vec<Vec<&factorseal::Permission>> = Vec::new();
        for grant in &grants {
            let group = groups.iter_mut().find(|group| {
                let first = group[0];
                first.principal == grant.principal
                    && first.application == grant.application
                    && grant_folder(first) == grant_folder(grant)
                    && first.scope == grant.scope
                    && first.operation == grant.operation
                    && entry_access::entry_label(first).is_some()
                    && entry_access::entry_label(grant).is_some()
            });
            if let Some(group) = group {
                group.push(grant);
            } else {
                groups.push(vec![grant]);
            }
        }
        let names = |group: &[&factorseal::Permission]| {
            let mut names: Vec<_> = group
                .iter()
                .filter_map(|grant| {
                    entry_access::entry_label(grant)?;
                    grant_secret_name(grant, entries).or_else(|| keyring_lookup(grant))
                })
                .collect();
            names.sort();
            names.dedup();
            names
        };
        let requester = header_requester(&grants, other_requests);
        let operation = single(grants.iter().map(|grant| grant.operation))
            .map_or("use", permission_operation_label)
            .to_lowercase();
        let question = match (&requester, groups.as_slice()) {
            (Some(requester), [group]) => ask(
                "Allow",
                application_name(std::path::Path::new(requester)),
                &format!("to {operation}"),
                secrets_word(&names(group), "secrets"),
            ),
            (Some(requester), _) => ask(
                "Allow",
                application_name(std::path::Path::new(requester)),
                &format!("to {operation}"),
                Word::Text("secrets".to_owned()),
            ),
            (None, _) => vec![Word::Text(format!(
                "Allow these programs to {operation} secrets?"
            ))],
        };
        let mut reasons: Vec<_> = grants
            .iter()
            .filter(|grant| secretspec_scope(grant.scope))
            .filter_map(|grant| grant.application.reason.clone())
            .collect();
        reasons.sort();
        reasons.dedup();
        let reason = quoted_reasons(&reasons).map(|reasons| {
            (
                reasons,
                requester.as_deref().map_or_else(
                    || "the app".to_owned(),
                    |requester| application_name(std::path::Path::new(requester)),
                ),
            )
        });
        let mut facts = Vec::new();
        let mut details = Vec::new();
        for group in &groups {
            let grant = group[0];
            let names = names(group);
            let mut rows = Vec::new();
            let secretspec = is_secretspec_request(grant);
            if requester.is_none() || !secretspec {
                rows.push(Fact::path(
                    IconName::SquareTerminal,
                    "Program",
                    if secretspec {
                        "SecretSpec".to_owned()
                    } else {
                        short_path(&grant.principal.application_id, home.as_deref())
                    },
                ));
            }
            if secretspec {
                if !names.is_empty() {
                    rows.push(
                        Fact::chips(
                            Glyph::Key,
                            if names.len() == 1 {
                                "Secret"
                            } else {
                                "Secrets"
                            },
                            names.clone(),
                        )
                        .note(profile_note(
                            grant.application.project.as_deref(),
                            grant.application.profile.as_deref(),
                        )),
                    );
                }
            } else {
                if names.len() > 1 || (requester.is_none() && !names.is_empty()) {
                    rows.push(Fact::chips(
                        Glyph::Key,
                        if names.len() == 1 {
                            "Secret"
                        } else {
                            "Secrets"
                        },
                        names.clone(),
                    ));
                }
                rows.push(Fact::text(
                    IconName::HardDrive,
                    "Keyring",
                    permission_access_type(grant.scope),
                ));
            }
            if let Some(chain) = launch_chain_label(&grant.application.declared_launch_chain) {
                rows.push(
                    Fact::text(IconName::Play, "Started by", chain)
                        .note(Some("Not verified".to_owned())),
                );
            }
            if let Some(folder) = grant_folder(grant) {
                rows.push(Fact::path(
                    IconName::Folder,
                    "Folder",
                    short_path(folder, home.as_deref()),
                ));
            }
            facts.push(rows);
            details.push(Fact::path(
                IconName::SquareTerminal,
                "Path",
                visible_text(&grant.principal.application_id),
            ));
            details.push(Fact::path(
                IconName::Asterisk,
                "SHA-256",
                digest_lines(&grant.principal.executable_digest),
            ));
            for grant in group {
                if !secretspec_scope(grant.scope)
                    && let Some(id) = entry_access::entry_label(grant)
                {
                    details.push(Fact::path(IconName::File, "Item", visible_text(&id)));
                }
            }
            details.push(Fact::text(
                IconName::HardDrive,
                "Stored in",
                permission_access_type(grant.scope),
            ));
        }
        Prompt {
            question,
            reason,
            facts,
            details,
            choices: grant_choices(&self.grants),
            value: false,
            password: Some("Vault password"),
            primary: "Allow",
            deny: "Deny",
        }
    }

    #[allow(clippy::too_many_lines)]
    fn request_prompt(&self) -> Prompt {
        let home = home();
        let contexts: Vec<_> = self
            .requests
            .iter()
            .map(|request| &request.context)
            .collect();
        let programs: Vec<_> = contexts
            .iter()
            .map(|context| context.executable.as_deref())
            .chain(
                self.unlocks
                    .iter()
                    .map(|(context, _)| context.executable.as_deref()),
            )
            .collect();
        let program = single(programs.iter().copied()).map(program_name);
        let names: Vec<_> = contexts
            .iter()
            .filter_map(|context| {
                project_coordinates(context).map(|(_, _, secret)| visible_text(secret))
            })
            .collect();
        let question = match (&program, contexts.len()) {
            (Some(program), 0) => vec![
                Word::Text("Unseal the system keyring for".to_owned()),
                Word::Program(program.clone()),
                Word::Text("?".to_owned()),
            ],
            (None, 0) => vec![Word::Text("Unseal the system keyring?".to_owned())],
            (Some(program), 1) if names.len() == 1 => ask(
                "Allow",
                program.clone(),
                "to read",
                Word::Secret(names[0].clone()),
            ),
            (Some(program), 1) => ask(
                "Allow",
                program.clone(),
                "to read",
                Word::Text("a keyring secret".to_owned()),
            ),
            (Some(program), count) => ask(
                "Allow",
                program.clone(),
                "to read",
                Word::Text(format!("{count} keyring secrets")),
            ),
            (None, _) => vec![Word::Text(
                "Allow these programs to read keyring secrets?".to_owned(),
            )],
        };
        let mut facts = Vec::new();
        let mut details = Vec::new();
        for context in &contexts {
            let mut rows = Vec::new();
            rows.extend(context.executable.as_ref().map(|executable| {
                Fact::path(
                    IconName::SquareTerminal,
                    "Program",
                    short_path(&executable.display().to_string(), home.as_deref()),
                )
            }));
            if let Some((project, profile, secret)) = project_coordinates(context) {
                if contexts.len() > 1 {
                    rows.push(Fact::chips(
                        Glyph::Key,
                        "Secret",
                        vec![visible_text(secret)],
                    ));
                }
                rows.push(Fact::text(
                    IconName::FolderOpen,
                    "Project",
                    profile_note(Some(project), Some(profile)).unwrap_or_default(),
                ));
            } else {
                rows.push(Fact::chips(
                    IconName::Search,
                    "Looks for",
                    lookup_chips(context),
                ));
            }
            if let Some(folder) = context.attributes.get("base_dir").cloned().or_else(|| {
                context
                    .working_directory
                    .as_ref()
                    .map(|folder| folder.display().to_string())
            }) {
                rows.push(Fact::path(
                    IconName::Folder,
                    "Folder",
                    short_path(&folder, home.as_deref()),
                ));
            }
            facts.push(rows);
            details.extend(context_details(context, home.as_deref()));
        }
        for (context, objects) in &self.unlocks {
            let mut rows = Vec::new();
            rows.extend(context.executable.as_ref().map(|executable| {
                Fact::path(
                    IconName::SquareTerminal,
                    "Program",
                    short_path(&executable.display().to_string(), home.as_deref()),
                )
            }));
            rows.push(if objects.is_empty() {
                Fact::text(Glyph::Key, "Items", "Not named by the app")
            } else {
                Fact::chips(
                    Glyph::Key,
                    "Items",
                    objects
                        .iter()
                        .map(|object| unlock_target_label(object))
                        .collect(),
                )
            });
            facts.push(rows);
            details.extend(context_details(context, home.as_deref()));
        }
        let sealed = !matches!(self.snapshot, Snapshot::Unsealed { .. });
        Prompt {
            question,
            reason: None,
            facts,
            details,
            choices: if contexts.is_empty() {
                &[]
            } else {
                grant_choices(&[])
            },
            value: false,
            password: sealed.then_some("Password to unseal"),
            primary: if sealed { "Unseal" } else { "Allow" },
            deny: "Deny",
        }
    }
}

fn context_details(context: &SecretServiceAccessContext, home: Option<&str>) -> Vec<Fact> {
    let mut details = Vec::new();
    details.extend(context.executable.as_ref().map(|executable| {
        Fact::path(
            IconName::SquareTerminal,
            "Path",
            visible_text(&executable.display().to_string()),
        )
    }));
    details.push(
        Fact::path(
            IconName::Cpu,
            "Process",
            context
                .process_id
                .map_or_else(|| "Unavailable".to_owned(), |pid| pid.to_string()),
        )
        .note((!context.sender.is_empty()).then(|| format!("D-Bus sender {}", context.sender))),
    );
    details.extend(context.working_directory.as_ref().map(|folder| {
        Fact::path(
            IconName::Folder,
            "Working folder",
            short_path(&folder.display().to_string(), home),
        )
    }));
    let lookups = lookup_chips(context);
    if !lookups.is_empty() {
        details.push(Fact::chips(IconName::Search, "Lookup", lookups));
    }
    details
}

enum Piece<'a> {
    Text(&'a str),
    Chip(&'a Word),
}

fn chip(word: &Word, cx: &App) -> Div {
    let theme = cx.theme();
    let (icon, text) = match word {
        Word::Program(text) => (gpui_component::Icon::from(IconName::SquareTerminal), text),
        Word::Secret(text) | Word::Text(text) => (gpui_component::Icon::from(Glyph::Key), text),
    };
    h_flex()
        .max_w_full()
        .min_w_0()
        .gap(rems(0.375))
        .pl(rems(0.5))
        .pr(rems(0.625))
        .py(rems(0.1875))
        .rounded(px(8.))
        .bg(theme.group_box)
        .border_1()
        .border_color(theme.border)
        .child(icon.size_4().flex_none().text_color(theme.muted_foreground))
        .child(
            div()
                .min_w_0()
                .overflow_hidden()
                .whitespace_nowrap()
                .text_ellipsis_middle()
                .child(visible_text(text)),
        )
}

fn sentence(words: &[Word], cx: &App) -> gpui::Stateful<Div> {
    let pieces: Vec<Piece> = words
        .iter()
        .flat_map(|word| match word {
            Word::Text(text) => text.split_whitespace().map(Piece::Text).collect(),
            Word::Program(_) | Word::Secret(_) => vec![Piece::Chip(word)],
        })
        .collect();
    let chip_at = |index: Option<usize>| {
        index
            .and_then(|index| pieces.get(index))
            .is_some_and(|piece| matches!(piece, Piece::Chip(_)))
    };
    let space = rems(0.125);
    let mut elements: Vec<Div> = Vec::new();
    for (index, piece) in pieces.iter().enumerate() {
        match piece {
            Piece::Text(text) => {
                if *text == "?"
                    && let Some(last) = elements.pop()
                {
                    elements.push(
                        h_flex()
                            .max_w_full()
                            .min_w_0()
                            .items_center()
                            .child(last)
                            .child(
                                div()
                                    .flex_none()
                                    .when(chip_at(index.checked_sub(1)), |mark| mark.ml(space))
                                    .child("?"),
                            ),
                    );
                } else {
                    elements.push(
                        div()
                            .when(chip_at(index.checked_sub(1)), |word| word.pl(space))
                            .when(chip_at(Some(index + 1)), |word| word.pr(space))
                            .child((*text).to_owned()),
                    );
                }
            }
            Piece::Chip(word) => elements.push(chip(word, cx)),
        }
    }
    h_flex()
        .id("access-question")
        .role(gpui::Role::Heading)
        .aria_label(question_text(words))
        .flex_wrap()
        .items_center()
        .gap_x(rems(0.3))
        .gap_y(rems(0.375))
        .text_size(rems(17. / 16.))
        .font_semibold()
        .children(elements)
}

fn fact_rows(facts: &[Fact], cx: &App) -> Div {
    let theme = cx.theme();
    v_flex().gap_0p5().children(facts.iter().map(|fact| {
        let value = match &fact.value {
            FactValue::Text(text) => div().child(visible_text(text)),
            FactValue::Path(path) => div()
                .font_family(crate::theming::MONO_FONT_FAMILY)
                .text_caption()
                .children(path.lines().map(|line| div().child(path_breaks(line)))),
            FactValue::Chips(values) => {
                h_flex()
                    .flex_wrap()
                    .gap_1p5()
                    .children(values.iter().map(|value| {
                        div()
                            .max_w_full()
                            .overflow_hidden()
                            .whitespace_nowrap()
                            .text_ellipsis_middle()
                            .px_2()
                            .py(px(1.))
                            .rounded(px(7.))
                            .bg(theme.group_box)
                            .border_1()
                            .border_color(theme.border)
                            .font_family(crate::theming::MONO_FONT_FAMILY)
                            .text_caption()
                            .child(visible_text(value))
                    }))
            }
        };
        h_flex()
            .gap_3()
            .items_center()
            .min_h(rems(2.25))
            .py_1()
            .child(
                fact.icon
                    .clone()
                    .size_4()
                    .flex_none()
                    .text_color(theme.muted_foreground),
            )
            .child(
                div()
                    .w(rems(5.25))
                    .flex_none()
                    .text_color(theme.muted_foreground)
                    .child(fact.label),
            )
            .child(
                v_flex()
                    .flex_1()
                    .min_w_0()
                    .gap_0p5()
                    .child(value)
                    .when_some(fact.note.clone(), |element, note| {
                        element.child(
                            div()
                                .text_caption()
                                .text_color(theme.muted_foreground)
                                .child(note),
                        )
                    }),
            )
    }))
}

fn section(label: &'static str, field: impl IntoElement, cx: &App) -> Div {
    v_flex()
        .gap_2()
        .child(
            div()
                .text_caption()
                .text_color(cx.theme().muted_foreground)
                .child(label),
        )
        .child(field)
}

fn error_line(error: String, cx: &App) -> Div {
    h_flex()
        .gap_1p5()
        .text_caption()
        .text_color(cx.theme().danger)
        .child(gpui_component::Icon::new(IconName::CircleAlert).size_3p5())
        .child(error)
}

fn password_field(
    password: &gpui::Entity<SecretInputState>,
    window: &Window,
    cx: &App,
) -> impl IntoElement {
    let focused = gpui::Focusable::focus_handle(password.read(cx), cx).is_focused(window);
    let target = password.clone();
    crate::controls::text_field(
        h_flex()
            .h_9()
            .pl_3()
            .gap_1()
            .rounded_md()
            .bg(crate::theming::input_background(cx))
            .on_mouse_down(gpui::MouseButton::Left, move |_, window, cx| {
                target.update(cx, |input, cx| input.focus(window, cx));
            })
            .child(
                gpui_component::Icon::from(Glyph::Key)
                    .size_4()
                    .text_color(cx.theme().muted_foreground),
            )
            .child(div().flex_1().min_w_0().child(password.clone())),
        focused,
        window,
        cx,
    )
}

impl AccessView {
    fn fit_window(&mut self, content_height: Pixels, window: &mut Window, cx: &mut Context<Self>) {
        let viewport = window.viewport_size();
        let body_overflow = content_height - self.details.scroll.bounds().size.height;
        let clipped = body_overflow >= px(1.);
        if self.details.clipped != clipped {
            self.details.clipped = clipped;
            cx.notify();
        }

        let desired_height = (viewport.height + body_overflow)
            .max(window.rem_size() * DEFAULT_HEIGHT_REMS)
            .ceil();
        let height = available_content_height(window, cx)
            .map_or(desired_height, |limit| desired_height.min(limit));
        let target = size(viewport.width, height);
        if (viewport.height - target.height).abs() < px(1.) {
            self.requested_size = None;
        } else if self.requested_size != Some(target) {
            // Some window managers acknowledge the resize on a later frame.
            self.requested_size = Some(target);
            window.defer(cx, move |window, _| window.resize(target));
        }
    }
}

impl Render for AccessView {
    #[allow(clippy::too_many_lines)]
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        self.reviewed_grants = if self.inputs.is_empty() {
            self.grants.clone()
        } else {
            Vec::new()
        };
        window.set_rem_size(crate::appearance::rem_size(cx));
        if !self.editor.initialized
            && let Some(request) = self.inputs.first_mut()
        {
            if let Some(initial) = request.initial.take() {
                match std::str::from_utf8(initial.expose()) {
                    Ok(value) => self
                        .editor
                        .value
                        .update(cx, |input, cx| input.set_value(value, window, cx)),
                    Err(_) => {
                        self.error = Some("This dialog supports text secrets only.".to_owned());
                    }
                }
            }
            self.editor.initialized = true;
        }
        if !self.editor.focused
            && !self.inputs.is_empty()
            && matches!(self.snapshot, Snapshot::Unsealed { .. })
        {
            self.editor
                .value
                .update(cx, |input, cx| input.focus(window, cx));
            self.editor.focused = true;
        }
        let theme = cx.theme().clone();
        let unsealed = matches!(self.snapshot, Snapshot::Unsealed { .. });
        let checking =
            self.reviewing && self.grants.is_empty() && self.inputs.is_empty() && unsealed;
        let busy =
            self.approving || matches!(self.snapshot, Snapshot::Unlocking { .. }) || checking;
        let choice = grant_choice(&self.grants, self.choice);
        if !self.grants.is_empty() {
            self.choice = Some(choice);
        }
        let entries = match &self.snapshot {
            Snapshot::Unsealed { contents, .. } => contents.entries.as_slice(),
            _ => &[],
        };
        let other_requests = self
            .requests
            .iter()
            .map(|request| &request.context)
            .chain(self.unlocks.iter().map(|(context, _)| context))
            .any(|context| {
                context
                    .executable
                    .as_deref()
                    .and_then(std::path::Path::to_str)
                    .is_none_or(|executable| {
                        !self
                            .grants
                            .iter()
                            .any(|grant| grant.principal.application_id == executable)
                    })
            });
        let mut prompt = if let Some(request) = self.inputs.first() {
            self.input_prompt(request)
        } else if !self.grants.is_empty() {
            self.grant_prompt(entries, other_requests)
        } else {
            self.request_prompt()
        };
        let password_required = self
            .group
            .as_ref()
            .is_some_and(|group| group.requires(factorseal::UnlockFactorKind::Password));
        if !unsealed && !matches!(self.snapshot, Snapshot::Uninitialized { .. }) {
            prompt.password = Some("Password to unseal");
            prompt.primary = "Unseal";
        }
        if !password_required {
            prompt.password = None;
        }
        let choices = h_flex()
            .id("grant-choice")
            .role(gpui::Role::RadioGroup)
            .aria_label("Allow")
            .p(px(3.))
            .gap(px(3.))
            .rounded(px(9.))
            .bg(theme.secondary)
            .children(prompt.choices.iter().enumerate().map(|(index, &option)| {
                let selected = option == choice;
                let label = option.label();
                h_flex()
                    .id(("grant-choice", index))
                    .role(gpui::Role::RadioButton)
                    .aria_label(label)
                    .aria_toggled(if selected {
                        gpui::Toggled::True
                    } else {
                        gpui::Toggled::False
                    })
                    .when(busy, |segment| {
                        segment.aria_description("Unavailable while processing")
                    })
                    .flex_1()
                    .min_w_0()
                    .h(rems(2.125))
                    .px_2()
                    .justify_center()
                    .gap_2()
                    .rounded(px(7.))
                    .text_color(if selected {
                        theme.foreground
                    } else {
                        theme.muted_foreground
                    })
                    .when(selected, |segment| {
                        segment.bg(theme.group_box).shadow_xs().font_semibold()
                    })
                    .when(busy, |segment| segment.opacity(0.5))
                    .when(!selected && !busy, |segment| {
                        segment
                            .cursor_pointer()
                            .hover(|segment| segment.text_color(theme.foreground))
                            .on_click(cx.listener(move |view, _, _, cx| {
                                view.choice = Some(option);
                                cx.notify();
                            }))
                    })
                    .child(option.icon().size_3p5().flex_none())
                    .child(div().min_w_0().truncate().child(label))
            }));
        let error = self.error.clone();
        let unlock_groups = self
            .snapshot
            .metadata()
            .map(|metadata| metadata.unlock_policy().groups().to_vec())
            .filter(|groups| groups.len() > 1)
            .map(|groups| {
                h_flex()
                    .gap_2()
                    .flex_wrap()
                    .children(groups.into_iter().enumerate().map(|(index, group)| {
                        let selected = self.group.as_ref() == Some(&group);
                        button(("access-factor", index))
                            .label(group.to_string())
                            .selected(selected)
                            .disabled(busy)
                            .on_click(cx.listener(move |view, _, _, cx| {
                                view.group = Some(group.clone());
                                cx.notify();
                            }))
                    }))
            });
        let technical_toggle = button("access-technical-details")
            .ghost()
            .small()
            .ml(rems(-0.5))
            .text_color(theme.muted_foreground)
            .icon(if self.details.expanded {
                IconName::ChevronDown
            } else {
                IconName::ChevronRight
            })
            .label(if self.details.needs_expansion() {
                "View full request"
            } else {
                "Details"
            })
            .on_click(cx.listener(|view, _, _, cx| {
                view.details.expanded = !view.details.expanded;
                view.details.scroll.set_offset(gpui::Point::default());
                cx.notify();
            }));
        let expired = self.expired
            && self.grants.is_empty()
            && self.requests.is_empty()
            && self.inputs.is_empty();
        let has_entry =
            !expired && (prompt.value || prompt.password.is_some() || unlock_groups.is_some());
        let entry = v_flex()
            .flex_none()
            .px_6()
            .pb_2()
            .gap_2()
            .child(
                v_flex()
                    .gap_4()
                    .when(prompt.value, |entry| {
                        entry.child(section("Secret value", self.editor.value.clone(), cx))
                    })
                    .children(unlock_groups)
                    .when_some(prompt.password, |entry, label| {
                        entry.child(section(
                            label,
                            div()
                                .when(busy, |field| field.opacity(0.6))
                                .child(password_field(&self.password, window, cx)),
                            cx,
                        ))
                    }),
            )
            .child(
                div()
                    .min_h(rems(1.5))
                    .children(error.clone().map(|error| error_line(error, cx))),
            );
        let content = if expired {
            v_flex()
                .px_6()
                .py_5()
                .gap_2()
                .child(
                    div()
                        .text_heading()
                        .font_semibold()
                        .child("This request expired"),
                )
                .child(
                    div()
                        .text_body()
                        .text_color(theme.muted_foreground)
                        .child("The app stopped waiting. Run it again to ask for access."),
                )
        } else {
            v_flex()
                .px_6()
                .py_5()
                .gap_4()
                .child(sentence(&prompt.question, cx))
                .when_some(prompt.reason.clone(), |body, (reason, who)| {
                    body.child(
                        v_flex()
                            .pl_3()
                            .py_0p5()
                            .border_l(px(3.))
                            .border_color(theme.border)
                            .child(div().italic().line_clamp(3).text_ellipsis().child(reason))
                            .child(
                                div()
                                    .text_caption()
                                    .text_color(theme.muted_foreground)
                                    .child(format!("Reason given by {who}")),
                            ),
                    )
                })
                .children(prompt.facts.iter().map(|facts| fact_rows(facts, cx)))
                .when(!prompt.choices.is_empty(), |body| {
                    body.child(section("Allow", choices, cx))
                })
                .when_some(error.clone().filter(|_| !has_entry), |body, error| {
                    body.child(error_line(error, cx))
                })
                .when(
                    matches!(self.snapshot, Snapshot::Uninitialized { .. }),
                    |body| {
                        body.child(div().text_body().child(
                            "Set up your vault in FactorSeal Desktop before allowing access.",
                        ))
                    },
                )
                .when(
                    self.details.expanded && !prompt.details.is_empty(),
                    |body| {
                        body.child(div().pt_2().font_semibold().child("Details"))
                            .child(fact_rows(&prompt.details, cx))
                    },
                )
        };
        let view = cx.entity().downgrade();
        let body = v_flex()
            .on_children_prepainted(move |children, window, cx| {
                if let Some(content) = children.first() {
                    let _ = view.update(cx, |view, cx| {
                        view.fit_window(content.size.height, window, cx);
                    });
                }
            })
            .id("access-request-body")
            .size_full()
            .overflow_hidden()
            .track_scroll(&self.details.scroll)
            .when(
                self.details.expanded,
                gpui::StatefulInteractiveElement::overflow_y_scroll,
            )
            .child(content.flex_none());
        crate::motion::enter(
            "access-request",
            v_flex()
                .size_full()
                .border_1()
                .border_color(theme.border)
                .capture_key_down(cx.listener(|_, event: &gpui::KeyDownEvent, _, cx| {
                    if event.keystroke.key == "escape" {
                        cx.stop_propagation();
                        cx.defer(deny);
                    }
                }))
                .bg(theme.background)
                .text_color(theme.foreground)
                .font_family(theme.font_family.clone())
                .text_body()
                .child(
                    h_flex()
                        .h_9()
                        .flex_none()
                        .px_3p5()
                        .gap_2()
                        .border_b_1()
                        .border_color(theme.border)
                        .bg(theme.sidebar)
                        .child(brand_mark(16., theme.foreground))
                        .child(div().text_caption().font_semibold().child("FactorSeal")),
                )
                .child(
                    div()
                        .flex_1()
                        .min_h_0()
                        .relative()
                        .child(body)
                        .when(self.details.expanded, |body| {
                            body.vertical_scrollbar(&self.details.scroll)
                        }),
                )
                .when(has_entry, |window| window.child(entry))
                .when(!expired, |window| {
                    window.child(
                        h_flex()
                            .flex_none()
                            .px_6()
                            .py_4()
                            .items_center()
                            .gap_2()
                            .border_t_1()
                            .border_color(theme.border)
                            .child(technical_toggle)
                            .child(div().flex_1())
                            .child(
                                button("deny-access")
                                    .ghost()
                                    .label(prompt.deny)
                                    .children(
                                        gpui::Keystroke::parse("escape")
                                            .ok()
                                            .map(|escape| Kbd::new(escape).outline()),
                                    )
                                    .disabled(self.approving)
                                    .on_click(cx.listener(|_, _, _, cx| {
                                        cx.defer(|cx| {
                                            deny(cx);
                                        });
                                    })),
                            )
                            .child(
                                button("allow-access")
                                    .primary()
                                    .min_w(rems(7.))
                                    .when(busy, |button| button.icon(IconName::LoaderCircle))
                                    .loading(busy)
                                    .disabled(
                                        self.details.needs_expansion()
                                            || (!busy
                                                && !matches!(
                                                    self.snapshot,
                                                    Snapshot::Sealed { .. }
                                                        | Snapshot::Unsealed { .. }
                                                )),
                                    )
                                    .label(prompt.primary)
                                    .on_click(
                                        cx.listener(|view, _, window, cx| view.allow(window, cx)),
                                    ),
                            ),
                    )
                })
                .when(expired, |window| {
                    window.child(
                        h_flex()
                            .p_6()
                            .justify_end()
                            .border_t_1()
                            .border_color(theme.border)
                            .child(
                                button("close-expired-access")
                                    .primary()
                                    .label("Close")
                                    .on_click(|_, _, cx| cx.defer(close)),
                            ),
                    )
                }),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn unlock_dialog_describes_collection_and_item_requests() {
        for path in [
            "/org/freedesktop/secrets/collection/factorseal",
            "/org/freedesktop/secrets/aliases/default",
        ] {
            assert!(unlock_target_label(path).contains("did not specify an individual secret"));
        }
        let item = "/org/freedesktop/secrets/collection/factorseal/item/example";
        assert_eq!(unlock_target_label(item), format!("Locked item: {item}"));
    }

    #[test]
    fn secretspec_requests_name_secretspec_and_where_it_was_launched_from() {
        let path = |name: &str| {
            std::env::temp_dir()
                .join("bin")
                .join(name)
                .to_string_lossy()
                .into_owned()
        };
        let caller = factorseal::CallerIdentity::new(
            factorseal::CallerPlatform::Windows,
            "S-1-5-21-1",
            path("factorseal.exe"),
            [7; 32],
            None,
        )
        .expect("a valid caller");
        let mut grant = factorseal::Permission {
            target: None,
            id: "p".to_owned(),
            scope: Some(factorseal::DocumentKind::SecretSpecProviderCache),
            operation: factorseal::PermissionOperation::Put,
            principal: factorseal::PermissionPrincipal::from(&caller),
            application: factorseal::VaultApplicationContext::new(
                Some("demo".to_owned()),
                None,
                None,
                None,
            )
            .expect("a valid context"),
            state: factorseal::PermissionState::Pending {
                created_at: 1,
                expires_at: 2,
                challenge: [0; 32],
                awaited: false,
                expiring_write: false,
            },
        };
        assert_eq!(requester_label(&[&grant]).as_deref(), Some("SecretSpec"));
        grant.scope = Some(factorseal::DocumentKind::LinuxSecretService);
        assert_eq!(
            requester_label(&[&grant]).as_deref(),
            Some(path("factorseal.exe").as_str())
        );

        // A SecretSpec write defaults to this write only. An incompatible
        // request must not silently broaden that choice to an hour.
        grant.scope = Some(factorseal::DocumentKind::SecretSpecProviderCache);
        let write = grant.clone();
        assert_eq!(
            grant_choice(std::slice::from_ref(&write), None),
            GrantChoice::Once
        );
        assert_eq!(GrantChoice::Once.lifetime(), (None, true));
        // A cache write repeats on every expiry, so it defaults to an hour,
        // but can still be approved for one write.
        let mut cache_write = write.clone();
        cache_write.state = factorseal::PermissionState::Pending {
            created_at: 1,
            expires_at: 2,
            challenge: [0; 32],
            expiring_write: true,
            awaited: false,
        };
        assert_eq!(
            grant_choice(std::slice::from_ref(&cache_write), None),
            GrantChoice::Hour
        );
        assert!(single_write_allowed(std::slice::from_ref(&cache_write)));
        assert_eq!(
            grant_choice(std::slice::from_ref(&cache_write), Some(GrantChoice::Once)),
            GrantChoice::Once
        );
        let mut read = write.clone();
        read.operation = factorseal::PermissionOperation::Get;
        assert!(!single_write_allowed(std::slice::from_ref(&read)));
        assert_eq!(
            grant_choice(std::slice::from_ref(&read), None),
            GrantChoice::Hour
        );
        let mixed = [write.clone(), read];
        assert_eq!(
            grant_choice(&mixed, Some(GrantChoice::Once)),
            GrantChoice::Once
        );
        assert_eq!(
            grant_choice(std::slice::from_ref(&write), Some(GrantChoice::Always)),
            GrantChoice::Always
        );
        grant.scope = Some(factorseal::DocumentKind::LinuxSecretService);

        assert_eq!(launch_chain_label(&[]), None);
        assert_eq!(
            launch_chain_label(&[path("secretspec.exe"), path("pwsh.exe"),]).as_deref(),
            Some("pwsh.exe → secretspec.exe")
        );
    }

    #[test]
    fn approval_excludes_requests_arriving_after_review() {
        assert_eq!(
            reviewed_pending(&["reviewed"], &["reviewed", "new"]),
            vec!["reviewed"]
        );
        assert_eq!(reviewed_pending(&["expired"], &["new"]), Vec::<&str>::new());
    }

    #[test]
    fn completing_one_ipc_request_does_not_dismiss_another() {
        let mut first = SecretServiceAccessContext {
            process_id: Some(42),
            ..Default::default()
        };
        first
            .attributes
            .insert("factorseal_request_id".into(), "1".into());
        let mut second = first.clone();
        second
            .attributes
            .insert("factorseal_request_id".into(), "2".into());
        assert!(!same_request(&first, &second));
        assert!(same_request(&first, &first));
        second.attributes = first.attributes.clone();
        second.process_id = Some(43);
        assert!(!same_request(&first, &second));
    }

    #[test]
    fn expiration_never_reuses_the_editor_for_the_next_request() {
        let mut queue = vec![("first", true), ("second", false)];
        assert!(prune_queue(&mut queue, |request| request.1));
        assert_eq!(queue, vec![("second", false)]);
        queue.push(("third", true));
        assert!(!prune_queue(&mut queue, |request| request.1));
        assert_eq!(queue, vec![("second", false)]);
    }

    #[test]
    fn project_details_only_parse_conventional_secretspec_paths() {
        let mut context = SecretServiceAccessContext::default();
        for (service, expected) in [
            (
                "secretspec/my-project/production/DATABASE_URL",
                Some(("my-project", "production", "DATABASE_URL")),
            ),
            ("custom-service", None),
            ("secretspec/project/", None),
            ("secretspec//default/TOKEN", None),
        ] {
            context
                .attributes
                .insert("service".to_owned(), service.to_owned());
            assert_eq!(project_coordinates(&context), expected);
        }
    }

    #[test]
    fn project_names_from_apps_lose_hidden_characters() {
        let mut context = SecretServiceAccessContext::default();
        context.attributes.insert(
            "service".to_owned(),
            "secretspec/demo\u{202E}ppa/default/TOKEN".to_owned(),
        );
        let (project, profile, _) = project_coordinates(&context).unwrap();
        assert_eq!(
            profile_note(Some(project), Some(profile)).as_deref(),
            Some("demoppa, default profile")
        );
        assert_eq!(
            profile_note(Some("my\u{200B}  \tapp"), None).as_deref(),
            Some("my app")
        );
        assert_eq!(profile_note(None, None), None);
    }

    fn secretspec_grant(executable: &str, profile: Option<&str>) -> factorseal::Permission {
        factorseal::Permission {
            target: Some(Box::new(factorseal::PermissionTarget::ProjectEntry {
                namespace: b"demo-app".to_vec(),
                address: factorseal::SecretAddress::SecretSpec {
                    address: factorseal::SecretSpecAddress::Convention {
                        project: "demo-app".to_owned(),
                        profile: "default".to_owned(),
                        key: "DATABASE_URL".to_owned(),
                    },
                },
                project: "demo-app".to_owned(),
                base_dir: None,
            })),
            id: "grant".to_owned(),
            scope: Some(factorseal::DocumentKind::SecretSpecProviderCache),
            operation: factorseal::PermissionOperation::Get,
            principal: factorseal::PermissionPrincipal {
                platform: factorseal::CallerPlatform::Linux,
                user_id: "uid:1000".to_owned(),
                application_id: executable.to_owned(),
                executable_digest: [0; 32],
                signer_id: None,
            },
            application: factorseal::VaultApplicationContext::new(
                Some("demo-app".to_owned()),
                profile.map(str::to_owned),
                None,
                Some("Run migrations".to_owned()),
            )
            .unwrap(),
            state: factorseal::PermissionState::Pending {
                created_at: 1,
                expires_at: 2,
                challenge: [0; 32],
                awaited: false,
                expiring_write: false,
            },
        }
    }

    #[test]
    fn the_requester_header_only_shows_when_grants_are_all_that_is_asked() {
        let grant = secretspec_grant("/nix/store/abc-factorseal/bin/factorseal", None);
        assert_eq!(
            header_requester(&[&grant], false).as_deref(),
            Some("SecretSpec")
        );
        assert_eq!(header_requester(&[&grant], true), None);
    }

    #[test]
    fn requests_from_different_executables_get_no_shared_name() {
        let first = secretspec_grant("/usr/bin/tool", None);
        let mut second = secretspec_grant("/usr/bin/tool", None);
        assert_eq!(
            requester_label(&[&first, &second]).as_deref(),
            Some("SecretSpec")
        );
        second.principal.executable_digest = [1; 32];
        assert_eq!(requester_label(&[&first, &second]), None);
        second.principal = first.principal.clone();
        second.principal.application_id = "/opt/tool".to_owned();
        assert_eq!(requester_label(&[&first, &second]), None);
    }

    #[test]
    fn app_reasons_lose_hidden_characters_and_stay_short() {
        assert_eq!(
            display_reason("Run\u{202E}gnp.exe\u{200B} db\u{0007}\t\nmigrations"),
            "Rungnp.exe db migrations"
        );
        assert_eq!(display_reason("\u{2066}\u{FEFF}\u{E0041}"), "");
        let long = display_reason(&"word ".repeat(100));
        assert_eq!(long.chars().count(), REASON_LIMIT);
        assert!(long.ends_with("word…") || long.ends_with('…'));
        assert_eq!(quoted_reasons(&["\u{200B}".to_owned()]), None);
    }

    #[test]
    fn app_names_paths_and_keys_lose_hidden_characters_but_not_their_end() {
        let path = format!(
            "/home/user/{}/tool\u{202E}\n\nFolder /trusted",
            "a".repeat(300)
        );
        let visible = visible_text(&path);
        assert!(visible.ends_with("tool Folder /trusted"));
        assert!(!visible.contains(['\n', '\u{202E}']));
        assert_eq!(
            launch_chain_label(&["secretspec\u{202e}.exe".to_owned()]).as_deref(),
            Some("secretspec.exe")
        );
        let mut grant = secretspec_grant("/usr/bin/tool\u{2066}\nSecretSpec", None);
        grant.scope = Some(factorseal::DocumentKind::LinuxSecretService);
        assert_eq!(
            requester_label(&[&grant]).as_deref(),
            Some("/usr/bin/tool SecretSpec")
        );
    }

    #[test]
    fn a_shown_request_expires_when_its_app_stops_waiting() {
        let mut waiting = secretspec_grant("/usr/bin/tool", None);
        waiting.state = factorseal::PermissionState::Pending {
            created_at: 1,
            expires_at: 300,
            challenge: [0; 32],
            awaited: true,
            expiring_write: false,
        };
        assert!(awaited(&waiting));
        let mut given_up = waiting.clone();
        given_up.state = factorseal::PermissionState::Pending {
            created_at: 1,
            expires_at: 300,
            challenge: [0; 32],
            awaited: false,
            expiring_write: false,
        };
        assert!(!awaited(&given_up));
        let shown = std::slice::from_ref(&waiting);
        assert!(stopped_waiting(shown, std::slice::from_ref(&given_up)));
        assert!(!stopped_waiting(shown, std::slice::from_ref(&waiting)));
        assert!(!stopped_waiting(shown, &[]));
    }

    #[test]
    fn approval_shows_the_profile_once() {
        assert_eq!(
            grant_secret_name(&secretspec_grant("factorseal", Some("default")), &[]).as_deref(),
            Some("DATABASE_URL")
        );
        assert_eq!(
            grant_secret_name(&secretspec_grant("factorseal", Some("production")), &[]).as_deref(),
            Some("DATABASE_URL · Profile: default")
        );
    }

    #[test]
    fn a_keyring_request_names_the_item_it_reads() {
        let item = factorseal::SecretAddress::new("item/06f719e968dea3b3", None).unwrap();
        let mut grant = secretspec_grant("/usr/bin/secret-tool", None);
        grant.scope = Some(factorseal::DocumentKind::LinuxSecretService);
        grant.target = Some(Box::new(factorseal::PermissionTarget::ProjectEntry {
            namespace: b"service/gh:github.com".to_vec(),
            address: item.clone(),
            project: "service/gh:github.com".to_owned(),
            base_dir: None,
        }));
        grant.application.project = Some("service/gh:github.com".to_owned());
        let entry = |project: &str| factorseal::VaultEntryMetadata {
            access_project: Some(project.to_owned()),
            display_name: Some("gh:github.com\u{202E}".to_owned()),
            display_type: None,
            display_username: None,
            display_website: None,
            updated_at: None,
            favorite: false,
            document_kind: factorseal::DocumentKind::LinuxSecretService,
            partition: factorseal::SECRET_SERVICE_NAMESPACE.to_vec(),
            address: item.clone(),
        };
        let entries = [entry("service/other")];
        assert_eq!(grant_secret_name(&grant, &entries), None);
        assert_eq!(keyring_lookup(&grant).as_deref(), Some("gh:github.com"));
        assert_eq!(grant_folder(&grant), grant.application.base_dir.as_deref());
        if let Some(factorseal::PermissionTarget::ProjectEntry { base_dir, .. }) =
            grant.target.as_deref_mut()
        {
            *base_dir = Some("/home/john/dev/site".to_owned());
        }
        assert_eq!(grant_folder(&grant), Some("/home/john/dev/site"));
        let entries = [entry("service/gh:github.com")];
        assert_eq!(
            grant_secret_name(&grant, &entries).as_deref(),
            Some("gh:github.com")
        );
    }

    #[test]
    fn the_question_names_the_program_and_what_it_wants() {
        let names = |names: &[&str]| {
            names
                .iter()
                .map(|name| (*name).to_owned())
                .collect::<Vec<_>>()
        };
        assert_eq!(
            question_text(&ask(
                "Allow",
                "secret-tool".to_owned(),
                "to read",
                secrets_word(&names(&["gh:github.com"]), "secrets")
            )),
            "Allow secret-tool to read gh:github.com?"
        );
        assert_eq!(
            secrets_word(&names(&["A", "B", "C"]), "secrets"),
            Word::Text("3 secrets".to_owned())
        );
        assert_eq!(
            secrets_word(&[], "a secret"),
            Word::Text("a secret".to_owned())
        );
        assert_eq!(single(["a", "a"]), Some("a"));
        assert_eq!(single(["a", "b"]), None);
        assert_eq!(single(Vec::<&str>::new()), None);
    }

    #[test]
    fn paths_stay_short_but_keep_their_end() {
        assert_eq!(
            short_path(
                "/nix/store/fd3vmv0y5rizw82kk97bamnszdxwxmld-libsecret-0.21.8.2/bin/secret-tool",
                Some("/home/john")
            ),
            "/nix/store/…/bin/secret-tool"
        );
        assert_eq!(
            short_path("/home/john/dev/site", Some("/home/john")),
            "~/dev/site"
        );
        assert_eq!(
            short_path("/home/johnny/site", Some("/home/john")),
            "/home/johnny/site"
        );
        assert_eq!(short_path("/usr/bin/gh", None), "/usr/bin/gh");
        assert_eq!(
            path_breaks("~/my-app/src"),
            "~/\u{200B}my-\u{2060}app/\u{200B}src"
        );
        let store = "fd3vmv0y5rizw82kk97bamnszdxwxmld-libsecret-0.21.8.2";
        assert_eq!(
            path_breaks(&format!("/nix/store/{store}/bin")),
            format!("/\u{200B}nix/\u{200B}store/\u{200B}{store}/\u{200B}bin")
        );
        assert_eq!(
            digest_lines(&[0xab; 32]),
            format!("{0} {0} {0} {0}\n{0} {0} {0} {0}", "abababab")
        );
    }

    #[test]
    fn only_secretspec_writes_offer_a_single_use() {
        let mut write = secretspec_grant("/usr/bin/tool", None);
        write.operation = factorseal::PermissionOperation::Put;
        assert_eq!(
            grant_choices(std::slice::from_ref(&write)),
            [GrantChoice::Once, GrantChoice::Hour, GrantChoice::Always]
        );
        let read = secretspec_grant("/usr/bin/tool", None);
        assert_eq!(
            grant_choices(std::slice::from_ref(&read)),
            [GrantChoice::Hour, GrantChoice::Always]
        );
        assert_eq!(grant_choices(&[]), [GrantChoice::Hour, GrantChoice::Always]);
        assert_eq!(GrantChoice::Always.label(), "Always");
        assert_eq!(GrantChoice::Hour.lifetime(), (Some(3600), false));
    }

    #[test]
    fn approval_reason_stays_on_one_flowing_line() {
        assert_eq!(quoted_reasons(&[]), None);
        assert_eq!(
            quoted_reasons(&["Run\n\n  database\tmigrations\n".to_owned()]).as_deref(),
            Some("“Run database migrations”")
        );
        assert_eq!(
            quoted_reasons(&["Deploy".to_owned(), "Seed".to_owned()]).as_deref(),
            Some("“Deploy” “Seed”")
        );
    }
}
