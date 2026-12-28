//! Desktop is the consent surface. An account button approves just that item.
use super::*;
use crate::app::approval::{Fact, Word, fact_rows, long_site, sentence, wrapped};
use factorseal::personal::fill::{Field, Task as FillTask};
use gpui_component::kbd::Kbd;

#[derive(Default)]
struct BrowserWindow {
    current: Option<(AnyWindowHandle, gpui::Entity<BrowserView>)>,
    opening: Option<super::super::approval_window::Opening>,
}
impl Global for BrowserWindow {}

struct BrowserView {
    request: Prompt,
    snapshot: Snapshot,
    password: gpui::Entity<SecretInputState>,
    group: Option<factorseal::UnlockGroup>,
    collapsed_height: Option<gpui::Pixels>,
    replace: Option<usize>,
    requested_height: Option<gpui::Pixels>,
    choices: ScrollHandle,
    details: ScrollHandle,
    #[cfg(not(target_family = "wasm"))]
    generator: Option<gpui::Entity<generator::PasswordGenerator>>,
    error: Option<String>,
    pair_after_unlock: bool,
    // Keys reach only the focused element's path. Without the password
    // field (vault unsealed) Escape never reached the root's handler; the
    // root takes focus then.
    focus: gpui::FocusHandle,
    password_shown: bool,
    _submit: Subscription,
}

pub(super) fn setup(cx: &mut App) {
    cx.set_global(BrowserWindow::default());
}

fn close(cx: &mut App) {
    cx.global_mut::<BrowserWindow>().opening = None;
    if let Some((handle, view)) = cx.global_mut::<BrowserWindow>().current.take() {
        view.update(cx, |view, cx| {
            view.password.update(cx, SecretInputState::clear);
        });
        let _ = handle.update(cx, |_, window, _| window.remove_window());
    }
}

fn deny(session: &str, generation: u64, cx: &mut App) {
    if let Ok(mut hub) = cx.global::<BrowserGlobal>().hub.lock() {
        if !hub
            .prompt()
            .is_some_and(|prompt| prompt.session == session && prompt.generation == generation)
        {
            return;
        }
        hub.deny(session);
    }
    close(cx);
}

/// Keep one dialog bound to its original request. Cancellation, expiration,
/// sealing, and completion close it; a new session gets a fresh review surface.
pub(super) fn sync(request: Option<Prompt>, cx: &mut App) {
    let Some(request) = request else {
        close(cx);
        return;
    };
    let snapshot = cx.global::<DesktopWindow>().snapshot.clone();
    // An unsealed vault looks for matching logins first. Open only once there
    // is something to approve: a page with no stored login must not take the
    // foreground from the browser, only to close again.
    if matches!(request.state.as_str(), "reading" | "decoding" | "matching")
        && cx.global::<BrowserWindow>().current.is_none()
    {
        return;
    }
    if let Some((_, view)) = cx.global::<BrowserWindow>().current.clone() {
        if view.read(cx).request.session == request.session
            && view.read(cx).request.generation == request.generation
        {
            view.update(cx, |view, cx| {
                if matches!(snapshot, Snapshot::Unsealed { .. })
                    && !(view.request.state == "awaiting_approval"
                        && request.state == "awaiting_approval"
                        && request.passkey.is_some())
                {
                    view.password.update(cx, SecretInputState::clear);
                }
                // Never transfer confirmation to a different item or revision.
                if view.replace.is_some() && request.candidates != view.request.candidates {
                    view.replace = None;
                }
                view.snapshot = snapshot;
                view.request = request;
                if view.pair_after_unlock {
                    if matches!(view.snapshot, Snapshot::Unsealed { owned: true, .. })
                        && view.request.state == "awaiting_approval"
                    {
                        view.pair_after_unlock = false;
                        view.approve(None, cx);
                    } else if !matches!(view.snapshot, Snapshot::Unlocking { .. }) {
                        // Failed unlocks must not leave consent armed for a later unlock.
                        view.pair_after_unlock = false;
                    }
                }
                cx.notify();
            });
            return;
        }
        close(cx);
    }
    open(request, cx);
}

fn initial_height(request: &Prompt, snapshot: &Snapshot) -> f32 {
    if request.passkey.is_some() {
        return 28.;
    }
    if !matches!(snapshot, Snapshot::Unsealed { .. }) {
        return 24.;
    }
    if request.fields == [Field::NewPassword] {
        return if request.save_username.is_some() {
            31.5
        } else {
            28.5
        };
    }
    let rows = |limit| {
        request
            .candidates
            .iter()
            .take(limit)
            .fold(0., |sum, _| sum + 5.)
    };
    if request.one_time {
        18. + rows(4)
    } else if request.save_username.is_some() {
        (12. + rows(4)).max(16.)
    } else if request.candidates.len() > 1 {
        10. + rows(5)
    } else if !request.site.contains("://") {
        // Pairing shows the profile key.
        22.
    } else if long_site(&request.site) {
        18.
    } else {
        16.
    }
}

fn open(request: Prompt, cx: &mut App) {
    let height = initial_height(&request, &cx.global::<DesktopWindow>().snapshot);
    let session = request.session.clone();
    let generation = request.generation;
    let build = move |_, window: &mut Window, cx: &mut App| {
        let snapshot = cx.global::<DesktopWindow>().snapshot.clone();
        let session = request.session.clone();
        window.on_window_should_close(cx, move |_, cx| {
            let session = session.clone();
            cx.defer(move |cx| deny(&session, generation, cx));
            false
        });
        let view = cx.new(|cx| {
            let password =
                cx.new(|cx| SecretInputState::new(window, cx).placeholder("FactorSeal password"));
            password.update(cx, |input, cx| input.focus(window, cx));
            let submit = cx.subscribe_in(
                &password,
                window,
                |view: &mut BrowserView, _, event: &InputEvent, _, cx| {
                    if matches!(
                        event,
                        InputEvent::PressEnter {
                            secondary: false,
                            ..
                        }
                    ) {
                        // Submit the same action shown on the primary button.
                        if view.primary().is_some() {
                            view.submit(cx);
                        }
                    }
                },
            );
            BrowserView {
                request: request.clone(),
                group: snapshot
                    .metadata()
                    .map(|metadata| metadata.preferred_unlock_group().clone()),
                snapshot: snapshot.clone(),
                password,
                collapsed_height: None,
                replace: None,
                requested_height: None,
                choices: ScrollHandle::new(),
                details: ScrollHandle::new(),
                #[cfg(not(target_family = "wasm"))]
                generator: None,
                error: None,
                pair_after_unlock: false,
                focus: cx.focus_handle(),
                password_shown: false,
                _submit: submit,
            }
        });
        let state = cx.global_mut::<BrowserWindow>();
        state.opening = None;
        state.current = Some((window.window_handle(), view.clone()));
        cx.new(|cx| Root::new(view, window, cx))
    };
    let options = move |layered, cx: &App| {
        let rem = crate::appearance::rem_size(cx);
        let mut options = super::super::approval_window::options(
            layered,
            "FactorSeal browser access",
            "dev.factorseal.BrowserAccess",
            gpui::size(rem * 34., rem * height),
            cx,
        );
        options.window_min_size = Some(gpui::size(rem * 28., rem * 16.));
        options
    };
    cx.global_mut::<BrowserWindow>().opening = Some(super::super::approval_window::open(
        options,
        build,
        move |error, cx| {
            eprintln!("FactorSeal: could not open browser approval window: {error}");
            deny(&session, generation, cx);
        },
        cx,
    ));
}

impl BrowserView {
    #[cfg(not(target_family = "wasm"))]
    fn verify_passkey(&mut self, index: Option<usize>, allow_p384: bool, cx: &mut Context<Self>) {
        let Some(group) = self.group.clone() else {
            return;
        };
        let value = self.password.read(cx).value();
        let requires_password = group.requires(factorseal::UnlockFactorKind::Password);
        if requires_password && value.is_empty() {
            self.error = Some("Enter your FactorSeal password.".into());
            cx.notify();
            return;
        }
        let hub = Arc::clone(&cx.global::<BrowserGlobal>().hub);
        let session = self.request.session.clone();
        let generation = self.request.generation;
        let Some(approval) = hub.lock().ok().and_then(|mut hub| {
            hub.begin_passkey_verification(&session, generation, index, allow_p384)
        }) else {
            return;
        };
        let password = Zeroizing::new(if requires_password {
            value.as_bytes().to_vec()
        } else {
            Vec::new()
        });
        self.password.update(cx, SecretInputState::clear);
        let runtime = Arc::clone(&cx.global::<RuntimeGlobal>().0);
        self.error = None;
        self.request.state = "verifying_passkey".into();
        cx.notify();
        cx.spawn(async move |view, cx| {
            let consent = approval.clone();
            let result =
                smol::unblock(move || runtime.verify_passkey(group, password, consent)).await;
            let (proof, error) = match result {
                Ok(proof) => (Some(proof), None),
                Err(error) => (None, Some(error)),
            };
            if let Ok(mut hub) = hub.lock() {
                hub.complete_passkey_verification(&session, generation, approval, proof);
            }
            let _ = view.update(cx, |view, cx| {
                view.error = error;
                cx.notify();
            });
        })
        .detach();
    }

    fn unlock(&mut self, cx: &mut Context<Self>) {
        let Snapshot::Sealed { metadata, .. } = &self.snapshot else {
            return;
        };
        let metadata = metadata.clone();
        let group = self
            .group
            .clone()
            .unwrap_or_else(|| metadata.preferred_unlock_group().clone());
        let value = self.password.read(cx).value();
        if group.requires(factorseal::UnlockFactorKind::Password) && value.is_empty() {
            self.error = Some("Enter your FactorSeal password.".into());
            cx.notify();
            return;
        }
        let password = if group.requires(factorseal::UnlockFactorKind::Password) {
            Zeroizing::new(value.as_bytes().to_vec())
        } else {
            Zeroizing::new(Vec::new())
        };
        self.password.update(cx, SecretInputState::clear);
        let runtime = Arc::clone(&cx.global::<RuntimeGlobal>().0);
        match runtime.unlock(metadata.clone(), group.clone(), password) {
            Ok(()) => {
                // This view is bound to the reviewed session and generation;
                // cancellation or replacement discards this consent with it.
                self.pair_after_unlock = self.request.site == "Pair browser profile";
                self.snapshot = Snapshot::Unlocking {
                    metadata,
                    group,
                    step: UnlockStep::default(),
                };
                self.error = None;
            }
            Err(error) => self.error = Some(error.to_owned()),
        }
        cx.notify();
    }

    fn approve(&self, index: Option<usize>, cx: &App) {
        if let Ok(mut hub) = cx.global::<BrowserGlobal>().hub.lock() {
            hub.approve(&self.request.session, self.request.generation, index);
        }
    }
}

fn task(request: &Prompt) -> FillTask {
    FillTask::for_fields(&request.fields).unwrap_or(FillTask::Login)
}

// Describe only the fields in this request. The item values stay in the vault
// until approval, and an occupied field may have been left out of the request.
fn field_summary(fields: &[Field]) -> Option<String> {
    if !matches!(
        FillTask::for_fields(fields),
        Some(FillTask::Card | FillTask::Identity)
    ) {
        return None;
    }
    let (first, rest) = fields.split_first()?;
    // Wrap between fields, not in the middle of "phone number" or "street address".
    let label = |field: &Field| field.label().replace(' ', "\u{a0}");
    let mut summary = label(first);
    for (index, field) in rest.iter().enumerate() {
        summary.push_str(if index + 1 == rest.len() {
            " and\u{a0}"
        } else {
            ", "
        });
        let mut name = label(field);
        name.make_ascii_lowercase();
        summary.push_str(&name);
    }
    Some(summary)
}

fn question(request: &Prompt, replacing: bool) -> Vec<Word> {
    if let Some(passkey) = &request.passkey {
        let site = Word::Site(request.site.clone());
        return if passkey.registration_account.is_some() {
            vec![
                Word::Text("Create a passkey for".into()),
                site,
                Word::Text("?".into()),
            ]
        } else {
            vec![
                Word::Text("Sign in to".into()),
                site,
                Word::Text("with a passkey?".into()),
            ]
        };
    }
    if request.site == "Pair browser profile" {
        return vec![Word::Text(
            "Pair this browser profile with FactorSeal?".into(),
        )];
    }
    if request.site == "Disconnect browser profile" {
        return vec![Word::Text("Disconnect this browser profile?".into())];
    }
    let lead = if replacing && request.one_time {
        "Replace the one-time password for"
    } else if replacing {
        "Replace the saved password for"
    } else if request.save_username.is_some() && task(request) != FillTask::Generate {
        "Save a login for"
    } else if request.one_time {
        "Add a one-time password for"
    } else {
        match task(request) {
            FillTask::Login => "Fill a login on",
            FillTask::Username => "Fill a username on",
            FillTask::Password => "Fill a password on",
            FillTask::Code => "Fill a verification code on",
            FillTask::Card => "Fill card details on",
            FillTask::Identity => "Fill personal details on",
            FillTask::Generate => "Generate a password for",
        }
    };
    vec![
        Word::Text(lead.into()),
        Word::Site(request.site.clone()),
        Word::Text("?".into()),
    ]
}

impl BrowserView {
    /// Grows the window until its details fit, as far as the screen allows.
    fn fit(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let viewport = window.viewport_size();
        let extra = self.details.max_offset().y;
        if extra < px(1.) {
            self.requested_height = None;
            return;
        }
        let Some(screen) = window.display(cx) else {
            return;
        };
        let frame = window.bounds();
        let available = screen.visible_bounds().bottom() - frame.bottom();
        let height = (viewport.height + extra.min(available)).ceil();
        if height > viewport.height && self.requested_height != Some(height) {
            self.requested_height = Some(height);
            window.defer(cx, move |window, _| {
                window.resize(size(viewport.width, height));
            });
        }
    }

    fn ready(&self) -> bool {
        self.request.state == "awaiting_approval"
            && matches!(self.snapshot, Snapshot::Unsealed { owned: true, .. })
    }
    /// A passkey request asks for the unlock factors again, even while the
    /// vault is unsealed.
    fn passkey_review(&self) -> bool {
        self.ready() && self.request.passkey.is_some()
    }
    fn needs_password(&self) -> bool {
        (matches!(self.snapshot, Snapshot::Sealed { .. }) || self.passkey_review())
            && self
                .group
                .as_ref()
                .is_some_and(|group| group.requires(factorseal::UnlockFactorKind::Password))
    }
    fn single_fill(&self) -> bool {
        self.request.passkey.is_none()
            && self.request.save_username.is_none()
            && !self.request.one_time
            && self.request.candidates.len() == 1
    }
    /// Pairing asks the user to compare a key first, and a choice between
    /// accounts has no obvious answer. Those stay without a shortcut.
    fn has_shortcut(&self) -> bool {
        if self.request.passkey.is_some() {
            return self.ready() && self.primary().is_some();
        }
        self.ready()
            && self.request.site.starts_with("https://")
            && (self.single_fill()
                || self.replace.is_some()
                || self.request.candidates.is_empty()
                || task(&self.request) == FillTask::Generate)
    }
    /// The label for the only thing this passkey request can do. Signing in
    /// with one of several accounts needs a choice first.
    fn passkey_action(&self) -> Option<&'static str> {
        let passkey = self.request.passkey.as_ref()?;
        if passkey.registration_account.is_some() {
            return Some(if passkey.p384_required {
                "Create P-384 passkey"
            } else {
                "Create passkey"
            });
        }
        #[cfg(not(target_family = "wasm"))]
        if passkey.accounts.len() == 1 {
            return Some("Sign in");
        }
        None
    }

    #[cfg(not(target_family = "wasm"))]
    fn use_native_passkey(&self, cx: &mut Context<Self>) {
        let session = self.request.session.clone();
        let generation = self.request.generation;
        cx.defer(move |cx| {
            let ended = cx
                .global::<BrowserGlobal>()
                .hub
                .lock()
                .is_ok_and(|mut hub| hub.use_native_passkey(&session, generation));
            if ended {
                close(cx);
            }
        });
    }

    fn deny(&self, cx: &mut Context<Self>) {
        let session = self.request.session.clone();
        let generation = self.request.generation;
        cx.defer(move |cx| deny(&session, generation, cx));
    }

    fn profile(&self, short: bool, cx: &App) -> Div {
        let key = &self.request.key;
        let mut facts = Vec::new();
        if let Some(name) = self.request.browser {
            facts.push(Fact::text(IconName::Globe, "Browser", name));
        }
        let id = if short {
            format!("{}…", &key[..16])
        } else {
            wrapped(key)
        };
        facts.push(Fact::path(IconName::User, "Profile key", id));
        fact_rows(&facts, cx)
    }

    #[cfg(not(target_family = "wasm"))]
    fn generate(&mut self, cx: &mut Context<Self>) -> gpui::Entity<generator::PasswordGenerator> {
        self.generator
            .get_or_insert_with(|| cx.new(generator::PasswordGenerator::embedded))
            .clone()
    }

    #[cfg(not(target_family = "wasm"))]
    fn generation_issue(&self, cx: &App) -> Option<String> {
        if self.ready()
            && let Some(generator) = &self.generator
        {
            let Some(length) = generator.read(cx).preview_length() else {
                return Some("Could not generate a password. Try again.".into());
            };
            if let Some([min, max]) = self.request.limits {
                if length < usize::from(min) {
                    return Some(format!("This form requires at least {min} characters."));
                }
                if length > usize::from(max) {
                    return Some(format!("This form accepts at most {max} characters."));
                }
            }
        }
        None
    }

    fn can_save_generated(&self) -> bool {
        self.ready()
            && task(&self.request) == FillTask::Generate
            && self.request.save_username.is_some()
            && self.request.candidates.is_empty()
    }

    #[cfg(not(target_family = "wasm"))]
    fn use_generated(&self, save: bool, cx: &mut Context<Self>) {
        if self.ready()
            && self.generation_issue(cx).is_none()
            && let Some(generator) = &self.generator
            && let Some(password) = generator.update(cx, |view, cx| view.selected_password(cx))
            && let Ok(mut hub) = cx.global::<BrowserGlobal>().hub.lock()
        {
            hub.use_generated(
                &self.request.session,
                self.request.generation,
                &password,
                save,
            );
        }
    }

    fn entry_icon(&self, index: usize, cx: &App) -> Div {
        // Only use icons already loaded by the vault. A request must never
        // cause a website lookup or display an image supplied by the page.
        #[cfg(not(target_family = "wasm"))]
        if let Snapshot::Unsealed { contents, .. } = &self.snapshot
            && let Some(entry) = contents.entries.iter().find(|entry| {
                personal_item_id(entry) == Some(self.request.candidates[index].id.as_str())
            })
        {
            let icon = cx
                .global::<DesktopWindow>()
                .view
                .try_lock()
                .ok()
                .and_then(|view| view.as_ref()?.read(cx).website_icons.icon(entry));
            return personal_entry_icon(entry, icon, None, 2.5, cx.theme());
        }
        #[cfg(target_family = "wasm")]
        let _ = index;
        let kind = match task(&self.request) {
            FillTask::Card => PersonalSecretKind::Card,
            FillTask::Identity => PersonalSecretKind::Identity,
            _ => PersonalSecretKind::Login,
        };
        personal_icon_tile(kind, 2.5, cx.theme())
    }

    fn entry(&self, index: usize, summary: Option<Div>, cx: &App) -> Div {
        let item = &self.request.candidates[index];
        let title = div().font_semibold().child(wrapped(&item.title));
        let hint = (!item.username.is_empty()).then(|| {
            div()
                .text_color(cx.theme().muted_foreground)
                .child(wrapped(&item.username))
        });
        let text = v_flex().gap_0p5().flex_1().min_w_0();
        let text = if let Some(summary) = summary {
            // Keep a card's masked ending next to its title, not in the list
            // of fields that will go to the site.
            text.child(
                h_flex()
                    .flex_wrap()
                    .gap_x_2()
                    .child(title.max_w_full())
                    .children(hint),
            )
            .child(summary)
        } else {
            text.child(title).children(hint)
        };
        h_flex()
            .min_w_0()
            .items_center()
            .gap_3()
            .child(self.entry_icon(index, cx))
            .child(text)
    }

    /// The submitted username already has one login, so updating it is the
    /// expected choice and another login would be a duplicate.
    fn updates_login(&self) -> bool {
        self.replace.is_none()
            && matches!(self.request.candidates.as_slice(), [login]
                if self.request.save_username.as_ref() == Some(&login.username))
    }

    fn rows(&self, cx: &Context<Self>) -> Div {
        let request = &self.request;
        let saving = request.save_username.is_some();
        let mut rows = v_flex();
        for (index, item) in request.candidates.iter().enumerate() {
            let replaces = saving || item.one_time;
            let action = if saving {
                "Update password"
            } else if item.one_time {
                "Replace code"
            } else if request.one_time {
                "Add code"
            } else {
                "Fill once"
            };
            rows = rows.child(
                h_flex()
                    .items_center()
                    .gap_3()
                    .py_3()
                    .border_t_1()
                    .border_color(cx.theme().border)
                    .child(self.entry(index, None, cx).flex_1())
                    .child(
                        button(("browser-account", index))
                            .flex_none()
                            .when(
                                self.updates_login(),
                                gpui_component::button::ButtonVariants::primary,
                            )
                            .label(action)
                            .on_click(cx.listener(move |view, _, _, cx| {
                                if replaces {
                                    view.replace = Some(index);
                                    cx.notify();
                                } else {
                                    view.approve(Some(index), cx);
                                }
                            })),
                    ),
            );
        }
        rows
    }

    fn passkey_body(&self, cx: &Context<Self>) -> Div {
        let mut body = v_flex()
            .gap_4()
            .child(sentence(&question(&self.request, false), cx));
        let Some(passkey) = &self.request.passkey else {
            return body;
        };
        let mut facts = vec![Fact::path(
            IconName::Globe,
            "Domain",
            wrapped(&passkey.rp_id),
        )];
        if let Some(account) = &passkey.registration_account {
            facts.push(Fact::path(IconName::User, "Account", wrapped(account)));
        }
        body = body.child(fact_rows(&facts, cx));
        if passkey.p384_required {
            body = body.child(div().text_color(cx.theme().muted_foreground).child(
                "This site does not accept post-quantum passkeys. FactorSeal can create a classical P-384 one instead.",
            ));
        }
        #[cfg(not(target_family = "wasm"))]
        if self.passkey_review() {
            body = body.child(Self::passkey_accounts(passkey, cx));
        }
        body
    }

    #[cfg(not(target_family = "wasm"))]
    fn passkey_accounts(
        passkey: &factorseal::browser::desktop::PasskeyPrompt,
        cx: &Context<Self>,
    ) -> Div {
        let choose = passkey.accounts.len() > 1;
        let mut rows = v_flex();
        for (index, account) in passkey.accounts.iter().enumerate() {
            // Two passkeys can share an account, so always show which one it is.
            let id = personal_detail::passkey_label(&account.credential_id);
            let text = v_flex().gap_0p5().flex_1().min_w_0();
            let text = if account.account.is_empty() {
                text.child(div().font_semibold().child(id))
            } else {
                text.child(div().font_semibold().child(wrapped(&account.account)))
                    .child(div().text_color(cx.theme().muted_foreground).child(id))
            };
            rows = rows.child(
                h_flex()
                    .items_center()
                    .gap_3()
                    .when(choose, |row| {
                        row.py_3().border_t_1().border_color(cx.theme().border)
                    })
                    .child(personal_icon_tile(
                        PersonalSecretKind::Login,
                        2.5,
                        cx.theme(),
                    ))
                    .child(text)
                    .when(choose, |row| {
                        row.child(
                            button(("passkey-account", index))
                                .flex_none()
                                .label("Sign in")
                                .on_click(cx.listener(move |view, _, _, cx| {
                                    view.verify_passkey(Some(index), false, cx);
                                })),
                        )
                    }),
            );
        }
        rows
    }

    fn body(&mut self, cx: &mut Context<Self>) -> Div {
        if self.request.passkey.is_some() {
            return self.passkey_body(cx);
        }
        let request = &self.request;
        let heading = sentence(&question(request, self.replace.is_some()), cx);
        let summary = field_summary(&request.fields)
            .map(|fields| div().text_color(cx.theme().muted_foreground).child(fields));
        let body = v_flex().gap_4();
        if self.ready() && self.single_fill() {
            return body.child(heading).child(self.entry(0, summary, cx));
        }
        // All choices fill the same fields. Show the scope once, including
        // when the user still needs to unseal the vault.
        let mut body = if let Some(summary) = summary {
            body.child(v_flex().gap_2().child(heading).child(summary))
        } else {
            body.child(heading)
        };
        if matches!(
            request.site.as_str(),
            "Pair browser profile" | "Disconnect browser profile"
        ) {
            body = body
                .child(self.profile(self.collapsed_height.is_none(), cx))
                .child(if request.site == "Pair browser profile" {
                    "Compare the profile key with the extension before pairing."
                } else {
                    "This profile will need to pair again to request fills."
                });
        } else {
            if let Some(name) = &request.save_username
                && (!self.ready()
                    || task(request) == FillTask::Generate
                    || request.candidates.is_empty()
                    || request.candidates.iter().any(|item| &item.username != name))
            {
                let label = if task(request) == FillTask::Generate && !request.candidates.is_empty()
                {
                    "Existing login"
                } else {
                    "Username"
                };
                body = body.child(fact_rows(
                    &[Fact::path(IconName::User, label, wrapped(name))],
                    cx,
                ));
            }
            if let Some(code) = &request.code {
                body = body.child(fact_rows(
                    &[Fact::text(Glyph::Key, "Code for", wrapped(code))],
                    cx,
                ));
            }
        }
        if !self.ready() {
            return body;
        }
        if let Some(index) = self.replace {
            return body.child(self.entry(index, None, cx));
        }
        #[cfg(not(target_family = "wasm"))]
        if task(request) == FillTask::Generate {
            return body.child(self.generate(cx));
        }
        let rows = self.rows(cx);
        if request.candidates.len() > 1 && request.save_username.is_none() && !request.one_time {
            // Scroll the choices, not the destination and field list. Leave
            // space for roughly five identities or four two-line accounts.
            body.child(
                div()
                    .relative()
                    .mr(rems(-1.))
                    .child(
                        v_flex()
                            .id("browser-fill-choices")
                            .max_h(rems(20.5))
                            .pr_4()
                            .overflow_y_scroll()
                            .track_scroll(&self.choices)
                            .child(rows.flex_none()),
                    )
                    .vertical_scrollbar(&self.choices),
            )
        } else {
            body.child(rows)
        }
    }

    fn unlock_controls(&self, cx: &Context<Self>) -> Div {
        let unlocking = matches!(self.snapshot, Snapshot::Unlocking { .. });
        let mut controls = v_flex().gap_3();
        if let Some(metadata) = self.snapshot.metadata() {
            let groups = metadata.unlock_policy().groups();
            if groups.len() > 1 {
                let mut choices = h_flex().gap_2().flex_wrap();
                for (index, group) in groups.iter().enumerate() {
                    let group = group.clone();
                    choices = choices.child(
                        button(("browser-factor", index))
                            .label(group.to_string())
                            .selected(self.group.as_ref() == Some(&group))
                            .disabled(unlocking)
                            .on_click(cx.listener(move |view, _, window, cx| {
                                view.password.update(cx, SecretInputState::clear);
                                view.group = Some(group.clone());
                                if group.requires(factorseal::UnlockFactorKind::Password) {
                                    view.password
                                        .update(cx, |input, cx| input.focus(window, cx));
                                }
                                cx.notify();
                            })),
                    );
                }
                controls = controls.child(choices);
            }
        }
        if self.needs_password() {
            controls = controls.child(field_label("Vault password", self.password.clone()));
        }
        match &self.snapshot {
            Snapshot::Uninitialized { .. } => {
                controls.child("Set up your vault in FactorSeal Desktop first.")
            }
            _ => controls,
        }
    }
    fn primary(&self) -> Option<&'static str> {
        let pairing = self.request.site == "Pair browser profile";
        match self.snapshot {
            Snapshot::Sealed { .. } => {
                return Some(if pairing { "Unseal & pair" } else { "Unseal" });
            }
            Snapshot::Unlocking { .. } => return Some("Unsealing…"),
            _ => {}
        }
        if !self.ready() {
            return None;
        }
        if self.request.passkey.is_some() {
            return self.passkey_action();
        }
        if task(&self.request) == FillTask::Generate {
            return Some(if self.can_save_generated() {
                "Save and fill"
            } else {
                "Fill password"
            });
        }
        if self.replace.is_some() {
            return Some(if self.request.one_time {
                "Replace code"
            } else {
                "Replace password"
            });
        }
        if pairing {
            return Some("Pair browser");
        }
        if self.request.site == "Disconnect browser profile" {
            return Some("Disconnect");
        }
        if self.request.save_username.is_some() || self.request.one_time {
            return Some(
                if self.request.candidates.is_empty() && !self.request.one_time {
                    "Save login"
                } else {
                    "Save as new login"
                },
            );
        }
        self.single_fill().then_some("Fill once")
    }

    fn submit(&mut self, cx: &mut Context<Self>) {
        if matches!(self.snapshot, Snapshot::Sealed { .. }) {
            self.unlock(cx);
        } else if self.ready() {
            #[cfg(not(target_family = "wasm"))]
            if let Some(passkey) = &self.request.passkey {
                let creating = passkey.registration_account.is_some();
                let allow_p384 = passkey.p384_required;
                self.verify_passkey((!creating).then_some(0), allow_p384 && creating, cx);
                return;
            }
            #[cfg(not(target_family = "wasm"))]
            if task(&self.request) == FillTask::Generate {
                self.use_generated(self.can_save_generated(), cx);
                return;
            }
            self.approve(
                if self.single_fill() {
                    Some(0)
                } else {
                    self.replace
                },
                cx,
            );
        }
    }

    fn status(&self) -> &'static str {
        match self.request.state.as_str() {
            "verifying_passkey" => "Verifying your unlock factors…",
            "matching" if self.request.passkey.is_some() => "Checking for passkeys…",
            "matching" => "Checking for matches…",
            "awaiting_context" | "releasing" => "Checking the original page…",
            _ => "Saving…",
        }
    }

    #[cfg(not(target_family = "wasm"))]
    fn native_passkey(&self, cx: &Context<Self>) -> Option<Div> {
        let undecided = matches!(
            self.request.state.as_str(),
            "awaiting_unseal" | "matching" | "awaiting_approval"
        );
        (self.request.passkey.is_some() && undecided).then(|| {
            h_flex().child(
                button("passkey-native")
                    .ghost()
                    .small()
                    .ml(rems(-0.5))
                    .label("Use another provider")
                    .on_click(cx.listener(|view, _, _, cx| view.use_native_passkey(cx))),
            )
        })
    }

    fn footer(&self, invalid: bool, cx: &Context<Self>) -> Div {
        let mut bar = h_flex()
            .flex_none()
            .px_6()
            .py_4()
            .items_center()
            .gap_2()
            .border_t_1()
            .border_color(cx.theme().border);
        if self.replace.is_some() {
            bar = bar.child(
                button("back-to-logins")
                    .ghost()
                    .label("Back")
                    .on_click(cx.listener(|view, _, _, cx| {
                        view.replace = None;
                        cx.notify();
                    })),
            );
        } else {
            bar = bar.child(
                button("browser-details")
                    .ghost()
                    .small()
                    .ml(rems(-0.5))
                    .text_color(cx.theme().muted_foreground)
                    .icon(if self.collapsed_height.is_some() {
                        IconName::ChevronDown
                    } else {
                        IconName::ChevronRight
                    })
                    .label("Details")
                    .on_click(cx.listener(|view, _, window, cx| {
                        let viewport = window.viewport_size();
                        if let Some(height) = view.collapsed_height.take() {
                            if viewport.height > height {
                                window.resize(size(viewport.width, height));
                            }
                        } else {
                            view.collapsed_height = Some(viewport.height);
                        }
                        cx.notify();
                    })),
            );
        }
        bar = bar.child(div().flex_1()).child(
            button("deny-browser")
                .ghost()
                .label(if task(&self.request) == FillTask::Generate {
                    "Cancel"
                } else {
                    "Deny"
                })
                .children(
                    gpui::Keystroke::parse("escape")
                        .ok()
                        .map(|key| Kbd::new(key).outline()),
                )
                .on_click(cx.listener(|view, _, _, cx| view.deny(cx))),
        );
        #[cfg(not(target_family = "wasm"))]
        if self.can_save_generated() {
            bar = bar.child(
                button("browser-fill-only")
                    .disabled(invalid)
                    .label("Fill only")
                    .on_click(cx.listener(|view, _, _, cx| view.use_generated(false, cx))),
            );
        }
        if let Some(label) = self.primary() {
            bar = bar.child(
                button("approve-browser")
                    .when(
                        !self.updates_login(),
                        gpui_component::button::ButtonVariants::primary,
                    )
                    .min_w(rems(7.))
                    .label(label)
                    .when(self.has_shortcut(), |button| {
                        button.children(
                            gpui::Keystroke::parse("ctrl-enter")
                                .ok()
                                .map(|key| Kbd::new(key).outline()),
                        )
                    })
                    .disabled(invalid || matches!(self.snapshot, Snapshot::Unlocking { .. }))
                    .on_click(cx.listener(|view, _, _, cx| view.submit(cx))),
            );
        }
        bar
    }
}

impl Render for BrowserView {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        window.set_rem_size(crate::appearance::rem_size(cx));
        let theme = cx.theme().clone();
        let unsealed = matches!(self.snapshot, Snapshot::Unsealed { owned: true, .. });
        let password_shown = self.needs_password();
        if password_shown && !self.password_shown {
            self.password
                .update(cx, |input, cx| input.focus(window, cx));
        } else if !self.focus.contains_focused(window, cx) {
            window.focus(&self.focus, cx);
        }
        self.password_shown = password_shown;
        let mut content = self.body(cx);
        if self.collapsed_height.is_some() && self.request.site.starts_with("https://") {
            content = content.child(self.profile(false, cx));
        }
        if !unsealed || self.passkey_review() {
            content = content.child(self.unlock_controls(cx));
        } else if !self.ready() {
            content = content.child(
                div()
                    .text_color(theme.muted_foreground)
                    .child(self.status()),
            );
        }
        #[cfg(not(target_family = "wasm"))]
        {
            content = content.children(self.native_passkey(cx));
        }
        #[cfg(not(target_family = "wasm"))]
        let issue = self.generation_issue(cx);
        #[cfg(target_family = "wasm")]
        let issue = None;
        let invalid = issue.is_some();
        let error = issue
            .or_else(|| self.error.clone())
            .or_else(|| match &self.snapshot {
                Snapshot::Sealed { error, .. } | Snapshot::Unsealed { error, .. } => error.clone(),
                Snapshot::Error(error) => Some(error.clone()),
                _ => None,
            });
        let root = v_flex()
            .size_full()
            .track_focus(&self.focus)
            .border_1()
            .border_color(theme.border)
            .bg(theme.background)
            .text_color(theme.foreground)
            .font_family(theme.font_family.clone())
            .text_body()
            .capture_key_down(cx.listener(|view, event: &gpui::KeyDownEvent, _, cx| {
                if event.keystroke.key == "escape" {
                    cx.stop_propagation();
                    view.deny(cx);
                } else if event.keystroke.key == "enter"
                    && event.keystroke.modifiers.control
                    && !event.is_held
                    && view.has_shortcut()
                {
                    cx.stop_propagation();
                    view.submit(cx);
                }
            }))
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
                    .on_children_prepainted({
                        let view = cx.entity();
                        move |_, window, cx| view.update(cx, |view, cx| view.fit(window, cx))
                    })
                    .id("browser-request-details")
                    .flex_1()
                    .min_h_0()
                    .overflow_y_scroll()
                    .track_scroll(&self.details)
                    .child(
                        content
                            .flex_none()
                            .px_6()
                            .py_5()
                            .when_some(error, |element, error| {
                                element.child(error_banner(error, theme.danger))
                            }),
                    ),
            )
            .child(self.footer(invalid, cx));
        crate::motion::enter("browser-request", root)
    }
}

#[cfg(test)]
mod tests {
    use super::{Field, Field::*, field_summary};

    fn summary(fields: &[Field]) -> String {
        field_summary(fields).unwrap().replace('\u{a0}', " ")
    }

    #[test]
    fn identity_summary_names_only_the_requested_fields_in_form_order() {
        assert_eq!(summary(&[Name, Tel]), "Full name and phone number");
        assert_eq!(
            summary(&[Tel, Email, StreetAddress]),
            "Phone number, email and street address"
        );
    }

    #[test]
    fn card_summary_preserves_partial_expiry_and_security_code_requests() {
        assert_eq!(summary(&[CcExpYear]), "Expiry year");
        assert_eq!(
            summary(&[CcNumber, CcExp, CcCsc]),
            "Card number, expiry date and security code"
        );
    }

    #[test]
    fn no_summary_for_logins_or_mixed_scopes() {
        for fields in [&[][..], &[Username], &[OneTimeCode], &[Name, CcNumber]] {
            assert_eq!(field_summary(fields), None);
        }
    }
}
