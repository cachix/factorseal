//! Browser consent uses the same compact approval surface as access grants.
use super::*;

#[derive(Default)]
struct BrowserWindow(Option<(AnyWindowHandle, gpui::Entity<BrowserView>)>);
impl Global for BrowserWindow {}

struct BrowserView {
    request: Prompt,
    snapshot: Snapshot,
    password: gpui::Entity<SecretInputState>,
    group: Option<factorseal::UnlockGroup>,
    details: bool,
    error: Option<String>,
    pair_after_unlock: bool,
    // Keys reach only the focused element's path. Without the password
    // field (vault unsealed) Escape never reached the root's handler; the
    // root takes focus then.
    focus: gpui::FocusHandle,
    _submit: Subscription,
}

pub(super) fn setup(cx: &mut App) {
    cx.set_global(BrowserWindow::default());
}

fn close(cx: &mut App) {
    if let Some((handle, view)) = cx.global_mut::<BrowserWindow>().0.take() {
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
        && cx.global::<BrowserWindow>().0.is_none()
    {
        return;
    }
    if let Some((_, view)) = cx.global::<BrowserWindow>().0.clone() {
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
    open(&request, &snapshot, cx);
}

fn open(request: &Prompt, snapshot: &Snapshot, cx: &mut App) {
    let session = request.session.clone();
    let generation = request.generation;
    let mut entity = None;
    let mut build = |window: &mut Window, cx: &mut App| {
        let session = session.clone();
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
                        // Submit the same action shown on the unlock button.
                        view.unlock(cx);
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
                details: false,
                error: None,
                pair_after_unlock: false,
                focus: cx.focus_handle(),
                _submit: submit,
            }
        });
        entity = Some(view.clone());
        cx.new(|cx| Root::new(view, window, cx))
    };
    let layered = cfg!(target_os = "linux") && std::env::var_os("WAYLAND_DISPLAY").is_some();
    let options = |layered, cx: &App| {
        super::super::approval_window::options(
            layered,
            "Browser access · FactorSeal",
            "dev.factorseal.BrowserAccess",
            gpui::size(px(500.), px(640.)),
            cx,
        )
    };
    let mut opened = cx.open_window(options(layered, cx), &mut build);
    if opened.is_err() && layered {
        opened = cx.open_window(options(false, cx), &mut build);
    }
    match opened {
        Ok(handle) => cx.global_mut::<BrowserWindow>().0 = Some((handle.into(), entity.unwrap())),
        Err(error) => {
            eprintln!("FactorSeal: could not open browser approval window: {error}");
            deny(&request.session, request.generation, cx);
        }
    }
}

impl BrowserView {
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

impl Render for BrowserView {
    #[allow(clippy::too_many_lines)] // Keep the security review and its explicit consent controls together.
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        window.set_rem_size(crate::appearance::rem_size(cx));
        let theme = cx.theme().clone();
        let unsealed = matches!(self.snapshot, Snapshot::Unsealed { owned: true, .. });
        let unlocking = matches!(self.snapshot, Snapshot::Unlocking { .. });
        let reviewing = self.request.state == "awaiting_approval";
        let pairing = self.request.site == "Pair browser profile";
        let revoking = self.request.site == "Disconnect browser profile";
        let saving = self.request.save_username.is_some();
        let one_time = self.request.one_time;
        let passkey = self.request.passkey.clone();
        let verifying = unsealed && self.request.state == "verifying_passkey";
        let passkey_review = unsealed && reviewing && passkey.is_some();
        let confirms = pairing || revoking || saving || one_time;
        let title = if pairing {
            "Pair browser profile"
        } else if revoking {
            "Disconnect browser profile"
        } else if saving {
            "Save login"
        } else if one_time {
            "Add one-time password"
        } else if let Some(passkey) = &passkey {
            if passkey.registration_account.is_some() {
                "Create a passkey"
            } else {
                "Sign in with a passkey"
            }
        } else {
            "Fill a login"
        };
        let mut summary = v_flex().p_4().gap_3().rounded_lg().bg(theme.muted)
            .child(div().text_heading().font_semibold().child(if pairing || revoking { "Browser extension".to_owned() } else { self.request.site.clone() }))
            .child(if pairing { "Allow this browser profile to request logins. Every fill still needs your approval." } else if revoking { "Remove this profile’s permission to request logins." } else if saving { "Save this website’s login to Personal secrets." } else if one_time { "Add this website’s one-time password to Personal secrets." } else if let Some(passkey) = &passkey {
                if passkey.p384_required { "This site offers P-384 for FactorSeal. Choose P-384 to create a classical passkey for this account." }
                else if passkey.registration_account.is_some() { "Create a post-quantum passkey for this account." }
                else { "Choose the account to sign in with." }
            } else { "Choose one account to fill once. The browser will check the original page again." });
        if let Some(passkey) = &passkey {
            summary = summary.child(div().child(format!("Passkey domain: {}", passkey.rp_id)));
            if let Some(account) = &passkey.registration_account {
                summary = summary.child(div().child(account.clone()));
            }
        }
        if let Some(username) = &self.request.save_username {
            summary = summary
                .child(div().child(format!("Username: {username}")))
                .child(div().child("Password: ••••••••"));
        }
        if let Some(code) = &self.request.code {
            summary = summary.child(div().min_w_0().truncate().child(format!("Code for {code}")));
        }
        if pairing || revoking {
            summary = summary.child(
                div()
                    .text_body()
                    .child(format!("Profile key: {}…", &self.request.key[..16])),
            );
        }
        let mut requests = v_flex().gap_4().child(summary).child(
            button("browser-technical-details")
                .ghost()
                .small()
                .label(if self.details {
                    "Hide technical details −"
                } else {
                    "Technical details +"
                })
                .on_click(cx.listener(|view, _, _, cx| {
                    view.details = !view.details;
                    cx.notify();
                })),
        );
        if self.details {
            requests = requests.child(
                div()
                    .text_caption()
                    .child(format!("Profile public key: {}", self.request.key)),
            );
        }
        if reviewing {
            for (index, candidate) in self.request.candidates.iter().enumerate() {
                let account = button(("browser-account", index))
                    .label(format!(
                        "{}{} · {}",
                        if saving {
                            "Update password: "
                        } else if one_time {
                            "Add to "
                        } else {
                            ""
                        },
                        candidate.title,
                        candidate.username
                    ))
                    .on_click(cx.listener(move |view, _, _, cx| view.approve(Some(index), cx)));
                requests = requests.child(v_flex().gap_1().child(account).when(
                    candidate.one_time,
                    |account| {
                        account.child(
                            div()
                                .text_caption()
                                .text_color(theme.warning)
                                .child("Replaces the current one-time password."),
                        )
                    },
                ));
            }
        }
        if passkey_review && let Some(passkey) = &passkey {
            for (index, account) in passkey.accounts.iter().enumerate() {
                requests = requests.child(
                    button(("passkey-account", index))
                        .label(personal_detail::passkey_choice(
                            &account.credential_id,
                            &account.account,
                        ))
                        .on_click(cx.listener(move |view, _, _, cx| {
                            view.verify_passkey(Some(index), false, cx);
                        })),
                );
            }
        }
        let mut groups = h_flex().gap_2().flex_wrap();
        if let Some(metadata) = self.snapshot.metadata() {
            for (index, group) in metadata.unlock_policy().groups().iter().enumerate() {
                let selected = self.group.as_ref() == Some(group);
                let group = group.clone();
                groups = groups.child(
                    button(("browser-factor", index))
                        .label(group.to_string())
                        .selected(selected)
                        .disabled(unlocking)
                        .on_click(cx.listener(move |view, _, _, cx| {
                            view.group = Some(group.clone());
                            cx.notify();
                        })),
                );
            }
        }
        let needs_password = (!unsealed || passkey_review)
            && self
                .group
                .as_ref()
                .is_some_and(|group| group.requires(factorseal::UnlockFactorKind::Password));
        // The password field keeps its focus handle while hidden, so focus
        // the root whenever the field is not drawn; otherwise Escape is lost.
        if !needs_password && !self.focus.is_focused(window) {
            window.focus(&self.focus, cx);
        }
        let error = self.error.clone().or_else(|| match &self.snapshot {
            Snapshot::Sealed { error, .. } | Snapshot::Unsealed { error, .. } => error.clone(),
            Snapshot::Error(error) => Some(error.clone()),
            _ => None,
        });
        let status = if unlocking {
            "Unsealing your vault…"
        } else if !unsealed {
            "Unseal your vault to continue here."
        } else {
            match self.request.state.as_str() {
                "awaiting_approval" if passkey_review => {
                    "Verify with a vault unlock method to continue."
                }
                "verifying_passkey" => "Verifying your unlock factors…",
                "matching" if passkey.is_some() => "Checking for passkeys…",
                "awaiting_context" | "releasing" if passkey.is_some() => {
                    "Checking the original page…"
                }
                "awaiting_approval" if pairing => {
                    "Pairing stays in effect until this profile is disconnected."
                }
                "awaiting_approval" => "Applies only to this request.",
                "matching" => "Checking for matching logins…",
                "awaiting_context" | "releasing" => "Checking the original page before filling…",
                _ => "Saving browser authorization…",
            }
        };
        let request = v_flex()
            .size_full()
            .track_focus(&self.focus)
            .border_1()
            .border_color(theme.border)
            .capture_key_down(cx.listener(|view, event: &gpui::KeyDownEvent, _, cx| {
                if event.keystroke.key == "escape" {
                    cx.stop_propagation();
                    let session = view.request.session.clone();
                    let generation = view.request.generation;
                    cx.defer(move |cx| deny(&session, generation, cx));
                }
            }))
            .bg(theme.background)
            .text_color(theme.foreground)
            .font_family(theme.font_family.clone())
            .text_body()
            .child(
                v_flex()
                    .p_6()
                    .gap_2()
                    .child(
                        h_flex()
                            .gap_2()
                            .items_center()
                            .child(brand_mark(22., theme.foreground))
                            .child(
                                div()
                                    .text_body()
                                    .text_color(theme.muted_foreground)
                                    .child("FactorSeal"),
                            ),
                    )
                    .child(div().text_heading().font_semibold().child(title)),
            )
            .child(
                div()
                    .id("browser-request-details")
                    .flex_1()
                    .min_h_0()
                    .px_6()
                    .overflow_y_scrollbar()
                    .pb_4()
                    .child(requests),
            )
            .child(
                v_flex()
                    .p_6()
                    .gap_3()
                    .border_t_1()
                    .border_color(theme.border)
                    .child(
                        div()
                            .text_caption()
                            .text_color(theme.muted_foreground)
                            .child(status),
                    )
                    .when(
                        (!unsealed || passkey_review)
                            && self.snapshot.metadata().is_some_and(|metadata| {
                                metadata.unlock_policy().groups().len() > 1
                            }),
                        |element| element.child(groups),
                    )
                    .when(needs_password && !unlocking, |element| {
                        element.child(field_label("Vault password", self.password.clone()))
                    })
                    .when_some(error, |element, error| {
                        element.child(error_banner(error, theme.danger))
                    })
                    .when(
                        matches!(self.snapshot, Snapshot::Uninitialized { .. }),
                        |element| {
                            element.child(
                                div()
                                    .text_body()
                                    .child("Set up your vault in FactorSeal Desktop first."),
                            )
                        },
                    )
                    .child(
                        h_flex()
                            .justify_end()
                            .gap_2()
                            .child(button("deny-browser").ghost().label("Deny").on_click(
                                cx.listener(|view, _, _, cx| {
                                    let session = view.request.session.clone();
                                    let generation = view.request.generation;
                                    cx.defer(move |cx| deny(&session, generation, cx));
                                }),
                            ))
                            .when(
                                passkey.is_some()
                                    && !verifying
                                    && matches!(
                                        self.request.state.as_str(),
                                        "awaiting_unseal" | "matching" | "awaiting_approval"
                                    ),
                                |element| {
                                    element.child(
                                        button("passkey-native")
                                            .ghost()
                                            .label("Use another provider")
                                            .on_click(cx.listener(|view, _, _, cx| {
                                                let session = view.request.session.clone();
                                                let generation = view.request.generation;
                                                cx.defer(move |cx| {
                                                    let ended = cx
                                                        .global::<BrowserGlobal>()
                                                        .hub
                                                        .lock()
                                                        .is_ok_and(|mut hub| {
                                                            hub.use_native_passkey(
                                                                &session, generation,
                                                            )
                                                        });
                                                    if ended {
                                                        close(cx);
                                                    }
                                                });
                                            })),
                                    )
                                },
                            )
                            .when_some(
                                passkey.as_ref().filter(|passkey| {
                                    passkey_review && passkey.registration_account.is_some()
                                }),
                                |element, passkey| {
                                    let allow_p384 = passkey.p384_required;
                                    element.child(
                                        button("create-passkey")
                                            .primary()
                                            .label(if allow_p384 {
                                                "Create P-384 passkey"
                                            } else {
                                                "Create passkey"
                                            })
                                            .on_click(cx.listener(move |view, _, _, cx| {
                                                view.verify_passkey(None, allow_p384, cx);
                                            })),
                                    )
                                },
                            )
                            .when(!unsealed || confirms, |element| {
                                element.child(
                                    button("approve-browser")
                                        .primary()
                                        .disabled(
                                            unlocking
                                                || (unsealed && !reviewing)
                                                || !matches!(
                                                    self.snapshot,
                                                    Snapshot::Sealed { .. }
                                                        | Snapshot::Unsealed { owned: true, .. }
                                                ),
                                        )
                                        .label(if unlocking {
                                            "Unsealing…"
                                        } else if !unsealed {
                                            if pairing {
                                                "Unseal & Pair"
                                            } else {
                                                "Unseal to continue"
                                            }
                                        } else if !reviewing {
                                            "Saving…"
                                        } else if revoking {
                                            "Disconnect profile"
                                        } else if saving {
                                            if self.request.candidates.is_empty() {
                                                "Save login"
                                            } else {
                                                "Save as new login"
                                            }
                                        } else if one_time {
                                            "Save as new login"
                                        } else {
                                            "Pair browser"
                                        })
                                        .on_click(cx.listener(|view, _, _, cx| {
                                            if matches!(view.snapshot, Snapshot::Sealed { .. }) {
                                                view.unlock(cx);
                                            } else {
                                                view.approve(None, cx);
                                            }
                                        })),
                                )
                            }),
                    ),
            );
        crate::motion::enter("browser-request", request)
    }
}
