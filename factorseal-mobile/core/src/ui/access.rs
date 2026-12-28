mod settings;
use super::controls::MARK;
use super::*;
use gpui::ColorExt as _;
pub(super) use settings::Timer;
use std::path::Path;

fn settings_path(directory: &str) -> std::path::PathBuf {
    let root = Path::new(directory);
    root.parent().unwrap_or(root).join("preferences.json")
}

// Other devices see this name. Take the one the phone already has, and keep it
// within the limits of a name typed by hand.
fn device_name(phone: Option<&str>, platform: api::Platform) -> String {
    let name = phone.map(activity::visible_text).unwrap_or_default();
    let end = name.floor_char_boundary(80);
    match (name[..end].trim(), platform) {
        ("", api::Platform::Android) => "Android",
        ("", api::Platform::Ios) => "iPhone",
        (name, _) => name,
    }
    .to_owned()
}

fn read_settings(directory: &str) -> serde_json::Value {
    std::fs::read(settings_path(directory))
        .ok()
        .and_then(|bytes| serde_json::from_slice::<serde_json::Value>(&bytes).ok())
        .filter(serde_json::Value::is_object)
        .unwrap_or_else(|| serde_json::json!({}))
}

pub(super) const CHEVRON: &[u8] = br#"<svg viewBox="0 0 24 24" xmlns="http://www.w3.org/2000/svg"><path fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" d="m9 6 6 6-6 6"/></svg>"#;
const SETUP: [(&str, &str); 4] = [
    ("Password only", "Enter it every time."),
    ("Password or biometrics", "Use either one to unlock."),
    ("Require both", "Password, then biometrics."),
    ("Biometrics only", "No password fallback."),
];
fn policy(index: usize) -> Vec<Vec<Factor>> {
    use Factor::{Biometric, Password};
    match index {
        1 => vec![vec![Password], vec![Biometric]],
        2 => vec![vec![Password, Biometric]],
        3 => vec![vec![Biometric]],
        _ => vec![vec![Password]],
    }
}
fn biometric_only(groups: &[Vec<Factor>]) -> bool {
    groups
        .iter()
        .any(|factors| factors.as_slice() == [Factor::Biometric])
}

// A password in a two-factor group is not a fallback for biometrics.
fn password_fallback(groups: &[Vec<Factor>]) -> bool {
    biometric_only(groups) && groups.iter().any(|g| g.as_slice() == [Factor::Password])
}

fn access_error(code: ErrorCode, setup: bool, fallback: bool) -> Option<&'static str> {
    Some(match code {
        ErrorCode::PasswordRejected => "Incorrect password. Try again.",
        ErrorCode::HardwareUnavailable if setup => {
            "This device can’t provide the hardware key needed to create a vault."
        }
        ErrorCode::HardwareUnavailable => "The vault’s hardware key is unavailable on this device.",
        ErrorCode::PolicyUnsupported => "This device doesn’t support that unlock method.",
        ErrorCode::SessionLocked => "Unlock your device and try again.",
        ErrorCode::Denied => "Biometric verification failed. Try again.",
        ErrorCode::CredentialInvalidated if fallback => {
            "The biometric key is no longer valid. Use your vault password."
        }
        ErrorCode::CredentialInvalidated => "The required device key is no longer valid.",
        ErrorCode::UiUnavailable if fallback => {
            "Biometrics are unavailable. Use your vault password."
        }
        ErrorCode::UiUnavailable => "Biometrics are unavailable. Try again later.",
        _ => return None,
    })
}
#[derive(Clone, Copy)]
pub(super) enum Pane {
    Security,
    Appearance,
    Generator,
}
impl Pane {
    pub(super) fn title(self) -> &'static str {
        match self {
            Self::Security => "Security",
            Self::Appearance => "Appearance",
            Self::Generator => "Password generator",
        }
    }
}
impl Mobile {
    pub(super) fn access_failed(&mut self, error: crate::core::Failure, biometric_unlock: bool) {
        if error.code == ErrorCode::Cancelled {
            self.notice = None;
            return;
        }
        let message = self.status.as_ref().and_then(|status| {
            let fallback = biometric_unlock
                && status.vault == VaultState::Sealed
                && password_fallback(&status.groups);
            if status.vault == VaultState::Sealed && error.code == ErrorCode::CredentialInvalidated
            {
                // A permanently invalid key is not a retry option. This affects
                // only this screen, never the policy or the factors we submit.
                if fallback {
                    self.unlock_step = UnlockStep::PasswordFallback;
                } else if status.groups.len() == 1
                    || self.unlock_step == UnlockStep::PasswordFallback
                {
                    self.unlock_step = UnlockStep::KeyInvalidated;
                }
            }
            access_error(error.code, status.vault == VaultState::Absent, fallback)
        });
        self.message(message.map_or(error.message, str::to_owned));
    }

    pub(super) fn offer_biometrics(&mut self, cx: &mut Context<Self>) {
        if matches!(self.page, Page::Starting) {
            return;
        }
        if PROMPT_EPOCH.swap(0, Ordering::AcqRel) == self.epoch
            && self.unlock_step == UnlockStep::Choose
            && self.preferences.automatic_biometrics
            && matches!(self.page, Page::Access)
            && !self.busy
            && self
                .status
                .as_ref()
                .is_some_and(|s| s.vault == VaultState::Sealed && biometric_only(&s.groups))
        {
            self.unlock(vec![Factor::Biometric], cx);
        }
    }

    pub(super) fn load_settings(&mut self) {
        self.device_name = device_name(native::device_name().as_deref(), self.platform);
        let settings = read_settings(&self.directory);
        self.preferences.automatic_biometrics =
            settings["automaticBiometrics"].as_bool().unwrap_or(false);
        self.preferences.offer_autofill = settings["offerAutofill"].as_bool().unwrap_or(true);
        self.preferences.dark = settings["dark"].as_bool();
        self.preferences.system_colors = settings["systemColors"].as_bool().unwrap_or(false);
        self.preferences.reduced_motion = settings["reducedMotion"].as_bool().unwrap_or(false);
        if let Ok(options) = serde_json::from_value::<factorseal::personal::generator::Options>(
            settings["generator"].clone(),
        ) && options.is_valid()
        {
            self.generator = options;
        }
        if let Some(name) = settings["deviceName"]
            .as_str()
            .filter(|s| !s.is_empty() && s.len() <= 80 && !s.chars().any(char::is_control))
        {
            name.clone_into(&mut self.device_name);
        }
        if let (Some(idle), Some(max)) = (
            settings["idleSeconds"].as_u64(),
            settings["maximumSeconds"].as_u64(),
        ) && (1..=max).contains(&idle)
            && max <= 86400
        {
            self.timers.lease = Lease {
                idle_seconds: idle,
                maximum_seconds: max,
            };
        }
        if let Some(seconds) = settings["clipboardSeconds"]
            .as_u64()
            .filter(|seconds| (10..=120).contains(seconds))
        {
            self.timers.clipboard_seconds = seconds;
        }
    }
    pub(super) fn save_settings(&mut self) {
        let mut settings = read_settings(&self.directory);
        settings["deviceName"] = self.device_name.clone().into();
        settings["idleSeconds"] = self.timers.lease.idle_seconds.into();
        settings["maximumSeconds"] = self.timers.lease.maximum_seconds.into();
        settings["clipboardSeconds"] = self.timers.clipboard_seconds.into();
        settings["automaticBiometrics"] = self.preferences.automatic_biometrics.into();
        settings["offerAutofill"] = self.preferences.offer_autofill.into();
        settings["dark"] = self.preferences.dark.into();
        settings["systemColors"] = self.preferences.system_colors.into();
        settings["reducedMotion"] = self.preferences.reduced_motion.into();
        settings["generator"] = serde_json::json!(self.generator);
        let path = settings_path(&self.directory);
        let temp = path.with_extension("gpui.tmp");
        if std::fs::write(&temp, settings.to_string())
            .and_then(|()| std::fs::rename(&temp, path))
            .is_err()
        {
            self.message("Could not save settings.");
        }
    }
    pub(super) fn start(&mut self, cx: &mut Context<Self>) {
        self.request(
            Request::Start {
                directory: self.directory.clone(),
                platform: self.platform,
            },
            cx,
            Self::status_changed,
        );
    }
    fn status_changed(&mut self, response: Response, _: &mut Window, cx: &mut Context<Self>) {
        let Response::Status(status) = response else {
            return;
        };
        self.status = Some(status);
        self.setup_mode = None;
        self.unlock_step = UnlockStep::Choose;
        self.notice = None;
        self.clear_inputs();
        if self
            .status
            .as_ref()
            .is_some_and(|s| s.vault == VaultState::Absent)
        {
            self.parked = None;
            if self.autofill.is_some() {
                finish_autofill(None, None);
                return;
            }
        }
        if self.unsealed() {
            if let Some(motion) = &mut self.unseal_motion {
                motion.open();
            }
            self.last_input = Instant::now();
            self.opened = Instant::now();
            self.active_lease = self.timers.lease;
            self.last_touch = self.opened;
            if self.autofill.is_some() {
                self.start_autofill(cx);
                return;
            }
            self.page = Page::Home;
            self.request(
                Request::SyncStart {
                    name: self.device_name.clone(),
                },
                cx,
                |this, response, _, cx| {
                    if let Response::Sync(view) = response {
                        this.last_exchange = view.last_exchange;
                    }
                    this.home(cx);
                },
            );
        } else {
            self.page = Page::Access;
        }
        self.offer_biometrics(cx);
    }
    pub(super) fn submit_password(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.notice = None;
        if let Some(input) = self.inputs.get("password")
            && input.read(cx).value().is_empty()
        {
            input.update(cx, |field, cx| field.focus(window, cx));
            self.message("Enter your vault password.");
            return;
        }
        if let Some(status) = self.status.as_ref() {
            if status.vault == VaultState::Absent {
                self.create(window, cx);
            } else if let Some(group) = status.groups.iter().find(|g| g.contains(&Factor::Password))
            {
                window.blur(cx);
                self.unlock(group.clone(), cx);
            }
        }
    }
    fn create(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let groups = policy(self.setup_mode.unwrap_or_default());
        let password = if groups.iter().any(|g| g.contains(&Factor::Password)) {
            let first = Zeroizing::new(self.value("password", cx));
            if first.is_empty() || first != Zeroizing::new(self.value("confirm", cx)) {
                self.correct_input("confirm", window, cx);
                self.message("Passwords don’t match. Confirm your password again.");
                return;
            }
            Some(Secret(first))
        } else {
            None
        };
        self.password_visible = None;
        window.blur(cx);
        self.request(
            Request::Create {
                groups,
                password,
                lease: self.timers.lease,
            },
            cx,
            Self::status_changed,
        );
    }
    fn unlock(&mut self, group: Vec<Factor>, cx: &mut Context<Self>) {
        let password = group
            .contains(&Factor::Password)
            .then(|| Secret(Zeroizing::new(self.value("password", cx))));
        self.notice = None;
        self.clear_inputs();
        self.request(
            Request::Unlock {
                group,
                password,
                lease: self.timers.lease,
            },
            cx,
            Self::status_changed,
        );
    }
    pub(super) fn choose_method(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        window.blur(cx);
        self.clear_inputs();
        self.setup_mode = None;
        self.unlock_step = UnlockStep::Choose;
        self.notice = None;
        self.scroll = ScrollHandle::new();
    }

    fn method_label(&self, index: usize, ink: Hsla) -> Div {
        let (title, description) = SETUP[index];
        let either = index == 1;
        div()
            .flex()
            .flex_col()
            .min_w_0()
            .gap_1()
            .child(
                div()
                    .font_weight(FontWeight::SEMIBOLD)
                    .when(either, gpui::Styled::text_xl)
                    .child(title),
            )
            .child(
                div()
                    .text_sm()
                    .text_color(if either {
                        ink.opacity(0.82)
                    } else {
                        self.colors.muted
                    })
                    .child(description),
            )
    }

    fn method(&self, index: usize, cx: &mut Context<Self>) -> Stateful<Div> {
        let (title, description) = SETUP[index];
        let either = index == 1;
        let ink = if either {
            self.colors.bg
        } else {
            self.colors.fg
        };
        let pressed = self.colors.line;
        let symbol = |icon: &'static [u8]| svg().data(icon).size(px(24.)).text_color(ink);
        let icon = match index {
            0 => controls::PASSWORD,
            2 => controls::SHIELD,
            _ => controls::PRINT,
        };
        let caption = self.method_label(index, ink);
        let arrow = svg()
            .data(CHEVRON)
            .size(px(18.))
            .flex_none()
            .text_color(ink.opacity(0.68));
        let row = div()
            .id(("method", index))
            .role(Role::Button)
            .aria_label(format!("{title}. {description}"))
            .flex()
            .gap_3()
            .px_4()
            .py_4()
            .min_h(px(80.))
            .text_color(ink)
            .opacity(1.)
            .when(!self.preferences.reduced_motion, |r| {
                r.transitions(|t| {
                    t.bg(Duration::from_millis(110))
                        .opacity(Duration::from_millis(110))
                })
            })
            .on_click(cx.listener(move |this, _, _, cx| {
                if !this.busy && this.epoch == EPOCH.load(Ordering::Acquire) {
                    this.setup_mode = Some(index);
                    this.notice = None;
                    this.scroll = ScrollHandle::new();
                    cx.notify();
                }
            }));
        if either {
            let badge = |icon| {
                div()
                    .flex()
                    .items_center()
                    .justify_center()
                    .size(px(44.))
                    .rounded_full()
                    .border_1()
                    .border_color(ink.opacity(0.25))
                    .bg(self.colors.fg)
                    .child(symbol(icon))
            };
            row.flex_col()
                .when(
                    !self.preferences.reduced_motion && !cx.reduce_motion(),
                    |r| r.relative().child(self.contact_with_edges(cx, 1., 1.)),
                )
                .rounded_2xl()
                .p_5()
                .gap_4()
                .bg(self.colors.fg)
                .active(|r| r.opacity(0.8))
                .child(
                    div()
                        .flex()
                        .items_center()
                        .child(badge(controls::PRINT))
                        .child(badge(controls::KEY).ml(px(-5.)))
                        .child(div().flex_1())
                        .child(arrow),
                )
                .child(caption)
        } else {
            row.items_center()
                .bg(self.colors.panel)
                .active(move |r| r.bg(pressed))
                .child(div().flex_none().child(symbol(icon)))
                .child(caption.flex_1())
                .child(arrow)
        }
    }

    fn methods(&self, height: f32, cx: &mut Context<Self>) -> Div {
        let others = self.group(
            [self.method(0, cx), self.method(2, cx), self.method(3, cx)],
            cx,
        );
        div()
            .flex()
            .flex_col()
            .gap_4()
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap_1()
                    .child(svg().data(MARK).size(px(36.)).text_color(self.colors.fg))
                    .child(
                        div()
                            .text_lg()
                            .font_weight(FontWeight::SEMIBOLD)
                            .say("FactorSeal"),
                    ),
            )
            .child(
                div()
                    .pt(px(((height - 620.) * 0.16).clamp(0., 48.)))
                    .pb_2()
                    .flex()
                    .flex_col()
                    .gap_2()
                    .child(
                        div()
                            .text_3xl()
                            .font_weight(FontWeight::SEMIBOLD)
                            .say("Set up your vault"),
                    )
                    .child(
                        div()
                            .text_color(self.colors.muted)
                            .say("How do you want to unlock it?"),
                    ),
            )
            .child(
                self.method(1, cx)
                    .mt(px(((height - 715.) * 0.16).clamp(0., 32.))),
            )
            .when(height >= 690., |group| {
                group.child(
                    div()
                        .pt_2()
                        .pl_1()
                        .text_sm()
                        .text_color(self.colors.muted)
                        .font_weight(FontWeight::SEMIBOLD)
                        .say("Other ways to unlock"),
                )
            })
            .child(others)
            .when(height < 690., gpui::Styled::gap_3)
    }

    fn access_title(&self, compact: bool, heading: &'static str, hint: &'static str) -> Div {
        if compact && !heading.is_empty() {
            return div()
                .flex()
                .items_center()
                .justify_center()
                .gap_2()
                .child(
                    svg()
                        .data(MARK)
                        .size(px(32.))
                        .flex_none()
                        .text_color(self.colors.fg),
                )
                .child(
                    div()
                        .font_weight(FontWeight::SEMIBOLD)
                        .text_lg()
                        .child(heading),
                );
        }
        div()
            .flex()
            .flex_col()
            .items_center()
            .gap_2()
            .text_center()
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap_1()
                    .child(
                        svg()
                            .data(MARK)
                            .size(px(if compact { 32. } else { 42. }))
                            .text_color(self.colors.fg),
                    )
                    .child(
                        div()
                            .text_lg()
                            .font_weight(FontWeight::SEMIBOLD)
                            .say("FactorSeal"),
                    ),
            )
            .when(!heading.is_empty(), |column| {
                column.child(
                    div()
                        .mt_2()
                        .text_2xl()
                        .font_weight(FontWeight::SEMIBOLD)
                        .child(heading),
                )
            })
            .when(!hint.is_empty(), |column| {
                column.child(div().text_color(self.colors.muted).text_sm().say(hint))
            })
    }

    pub(super) fn unlock_brand(&self, height: f32) -> Div {
        div()
            .flex()
            .flex_col()
            .w_full()
            .items_center()
            .gap_2()
            .flex_none()
            .pt(px(((height - 330.) * 0.29).clamp(0., 165.)))
            .child(unlock_animation::vault_mark(
                self.colors.fg,
                self.colors.bg,
                self.unseal_motion,
            ))
            .child(
                div()
                    .font_weight(FontWeight::SEMIBOLD)
                    .text_3xl()
                    .say("FactorSeal"),
            )
            .child(div().text_color(self.colors.muted).say(if self.unsealed() {
                "Vault unlocked"
            } else {
                "Your vault is sealed."
            }))
    }

    fn access_feedback(&self) -> Stateful<Div> {
        let message = self.notice.as_ref().map_or("", |(text, _)| text.as_str());
        let message = SharedString::from(message.to_owned());
        div()
            .id("access-message")
            .role(Role::Status)
            .aria_live(Live::Polite)
            .aria_label(message.clone())
            .min_h(px(24.))
            .w_full()
            .text_center()
            .text_sm()
            .text_color(self.colors.red)
            .child(message)
    }

    pub(super) fn access_screen(&mut self, window: &mut Window, cx: &mut Context<Self>) -> Div {
        let insets = window.insets().effective();
        let height = f32::from(window.viewport_size().height - insets.top - insets.bottom);
        let compact = height < 520.;
        let page = div()
            .flex()
            .flex_col()
            .w_full()
            .max_w(px(420.))
            .mx_auto()
            .px_2()
            .pb_4()
            .gap_3();
        let Some(status) = self.status.as_ref() else {
            return page
                .pt(px(height * 0.28))
                .child(self.access_title(compact, "", ""))
                .child(self.access_feedback())
                .when(!self.busy, |p| {
                    p.child(self.button(
                        "retry",
                        "Try again",
                        |this, _, cx| {
                            this.notice = None;
                            this.start(cx);
                        },
                        cx,
                    ))
                });
        };
        let setup = status.vault == VaultState::Absent;
        if !setup && self.unlock_step == UnlockStep::KeyInvalidated {
            return page
                .pt(px(height * 0.28))
                .child(self.access_title(
                    false,
                    "Can’t unlock this vault",
                    "A required device key is no longer valid. Open FactorSeal on another paired device or restore a backup in another vault.",
                ))
                .when(self.autofill.is_some(), |d| {
                    d.child(self.button("cancel-autofill", "Cancel", |this, _, cx| this.autofill_back(cx), cx))
                });
        }
        let can_choose = setup && native::biometric_available();
        if can_choose && self.setup_mode.is_none() {
            return page.px_1().child(self.methods(height, cx));
        }
        let groups = if setup {
            policy(self.setup_mode.unwrap_or_default())
        } else {
            status.groups.clone()
        };
        self.access_form(page, height, setup, &groups, window, cx)
    }

    // The vault refuses a weak password, so say so before it is confirmed.
    pub(super) fn rate_vault_password(
        &mut self,
        source: &Entity<SecretInputState>,
        cx: &mut Context<Self>,
    ) {
        if self
            .status
            .as_ref()
            .is_none_or(|status| status.vault != VaultState::Absent)
        {
            return;
        }
        self.vault_rating = Rating {
            strength: None,
            _job: Some(Self::rate(source, cx, |this, strength| {
                this.vault_rating.strength = Some(strength);
            })),
        };
    }

    fn password_field(&mut self, window: &mut Window, cx: &mut Context<Self>) -> Div {
        let visible = self.password_visible.is_some();
        let field = self.input("password", "", "Vault password", !visible, window, cx);
        self.input_group("password", window, cx)
            .child(div().min_w_0().flex_1().child(field))
            .children(
                self.vault_rating
                    .strength
                    .map(|strength| self.strength_text(strength).flex_none()),
            )
            .child(self.icon_button(
                "see-password",
                if visible {
                    "Hide password"
                } else {
                    "Show password"
                },
                if visible {
                    controls::HIDE
                } else {
                    controls::EYE
                },
                |this, _, _| {
                    this.password_visible = this.password_visible.is_none().then(Instant::now);
                },
                cx,
            ))
    }

    pub(super) fn setup_back(&self, cx: &mut Context<Self>) -> Div {
        div().flex_none().pt_4().px_6().flex().child(
            self.button("access-back", "Unlock method", Self::choose_method, cx)
                .aria_label("Change unlock method")
                .flex_row_reverse()
                .gap_2()
                .px_0()
                .self_start()
                .bg(gpui::transparent_black())
                .child(
                    svg()
                        .data(controls::BACK)
                        .size(px(20.))
                        .text_color(self.colors.fg),
                ),
        )
    }

    fn setup_header(&self, page: Div, compact: bool, available: f32) -> Div {
        let index = self.setup_mode.unwrap_or_default();
        let (method, _) = SETUP[index];
        let (icon, hint) = match index {
            1 => (
                controls::KEY,
                "You can unlock with this password or use biometrics instead.",
            ),
            2 => (
                controls::SHIELD,
                "Each unlock requires this password and a biometric check.",
            ),
            3 => (
                controls::PRINT,
                "There’s no password fallback. Changing the biometrics enrolled on this phone could lock you out of your vault.",
            ),
            _ => (
                controls::PASSWORD,
                "You’ll need this password every time you unlock your vault.",
            ),
        };
        page.when(!compact, |p| {
            p.child(
                div()
                    .mt_5()
                    .size(px(58.))
                    .rounded_2xl()
                    .bg(self.colors.panel)
                    .flex()
                    .items_center()
                    .justify_center()
                    .child(svg().data(icon).size(px(28.)).text_color(self.colors.fg)),
            )
        })
        .child(
            div()
                .font_weight(FontWeight::SEMIBOLD)
                .when(compact, gpui::Styled::text_xl)
                .when(!compact, gpui::Styled::text_3xl)
                .say(if index == 3 {
                    "Use biometrics only?"
                } else {
                    "Create your vault"
                }),
        )
        .when(!compact || index == 3, |p| {
            p.child(
                div()
                    .flex()
                    .flex_col()
                    .gap_1()
                    .pb_2()
                    .when(index != 3, |r| {
                        r.child(div().font_weight(FontWeight::SEMIBOLD).say(method))
                    })
                    .when(index == 3 || available >= 470., |r| {
                        r.child(div().text_color(self.colors.muted).say(hint))
                    }),
            )
        })
    }

    fn access_form(
        &mut self,
        mut page: Div,
        height: f32,
        setup: bool,
        groups: &[Vec<Factor>],
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Div {
        let compact = height < 520.;
        let available = f32::from(self.available_height(window));
        let password = groups.iter().any(|g| g.contains(&Factor::Password));
        let biometric = biometric_only(groups);
        let both = password && !biometric && groups.iter().any(|g| g.contains(&Factor::Biometric));
        let hint = if both {
            "Enter your password, then confirm with biometrics."
        } else {
            ""
        };
        page = if setup {
            self.setup_header(page, compact, available)
        } else if compact && !self.busy {
            page.child(self.access_title(compact, "Unlock your vault", hint))
        } else {
            page.min_h(px((available - 40.).max(0.)))
                .child(self.unlock_brand(available))
                .child(div().flex_1().min_h(px(12.)))
                .when(!hint.is_empty(), |d| {
                    d.child(
                        div()
                            .text_sm()
                            .text_center()
                            .text_color(self.colors.muted)
                            .say(hint),
                    )
                })
        };
        if let Some(form) = &self.autofill {
            page = page.child(
                div()
                    .text_sm()
                    .text_center()
                    .text_color(self.colors.muted)
                    .say(breakable(&form.destination())),
            );
        }
        if !setup && password && biometric && self.unlock_step == UnlockStep::Choose {
            return self.unlock_choices(page, cx);
        }
        let mut fields = div().w_full().flex().flex_col().gap_3().flex_none();
        if password {
            fields = fields.child(div().mt_2().child(self.password_field(window, cx)));
            if setup {
                let field = self.input("confirm", "", "Confirm vault password", true, window, cx);
                fields = fields.child(self.input_group("confirm", window, cx).child(field));
            }
        }
        if setup || password {
            let label = match (self.busy, setup, both) {
                (true, true, _) => "Creating vault…",
                (true, false, _) => "Unlocking…",
                (_, true, _) if !password => "Create without a password",
                (_, true, _) => "Create vault",
                (_, false, true) => "Continue to biometrics",
                _ => "Unlock",
            };
            fields = fields.when(setup, |p| p.child(div().h(px(8.)))).child(
                self.primary("access-submit", label, Self::submit_password, cx)
                    .min_h(px(52.))
                    .rounded_xl()
                    .when(self.busy, |b| b.opacity(0.65)),
            );
        }
        if !setup && biometric && self.unlock_step != UnlockStep::PasswordFallback {
            fields = fields.child(self.biometric_button(password, cx));
        }
        let fields = fields.child(self.access_feedback().when(setup, |d| d.min_h(px(44.))));
        // Keep the submit action and validation with the inputs, without changing
        // the screen layout abruptly as the keyboard crosses a height threshold.
        if self.viewport_height > self.available_height(window) && self.room_for_access_form(window)
        {
            page.child(reveal_field(
                fields.into_any_element(),
                self.scroll.clone(),
                false,
            ))
        } else {
            page.child(fields)
        }
    }

    pub(super) fn room_for_access_form(&self, window: &Window) -> bool {
        let header = if self.setup_mode.is_some() { 64. } else { 0. };
        self.available_height(window) >= px(header + 294.)
    }

    fn unlock_choices(&self, page: Div, cx: &mut Context<Self>) -> Div {
        page.child(self.biometric_button(false, cx))
            .child(
                self.button(
                    "use-password",
                    "Use vault password",
                    |this, window, cx| {
                        this.unlock_step = UnlockStep::Password;
                        this.notice = None;
                        this.input("password", "", "Vault password", true, window, cx);
                        if let Some(input) = this.inputs.get("password") {
                            input.update(cx, |field, cx| field.focus(window, cx));
                        }
                    },
                    cx,
                )
                .rounded_xl()
                .min_h(px(52.))
                .gap_2()
                .flex_row_reverse()
                .child(
                    svg()
                        .data(controls::KEY)
                        .size(px(20.))
                        .text_color(self.colors.fg),
                ),
            )
            .child(self.access_feedback())
            .child(
                div()
                    .flex()
                    .justify_center()
                    .gap_2()
                    .items_center()
                    .text_sm()
                    .text_color(self.colors.muted)
                    .child(
                        svg()
                            .data(controls::MOBILE)
                            .size(px(16.))
                            .text_color(self.colors.muted),
                    )
                    .child(div().truncate().child(self.device_name.clone())),
            )
    }

    fn biometric_button(&self, password: bool, cx: &mut Context<Self>) -> Stateful<Div> {
        self.button(
            "biometric-unlock",
            if self.busy && !password {
                "Unlocking…"
            } else {
                "Unlock with biometrics"
            },
            |this, window, cx| {
                window.blur(cx);
                this.unlock(vec![Factor::Biometric], cx);
            },
            cx,
        )
        .min_h(px(52.))
        .rounded_xl()
        .gap_2()
        .flex_row_reverse()
        .child(
            svg()
                .data(controls::PRINT)
                .size(px(22.))
                .text_color(if password {
                    self.colors.fg
                } else {
                    self.colors.bg
                }),
        )
        .when(!password, |b| {
            b.bg(self.colors.fg).text_color(self.colors.bg)
        })
    }

    pub(super) fn group<const N: usize>(
        &self,
        rows: [Stateful<Div>; N],
        cx: &Context<Self>,
    ) -> Div {
        let mut group = div().flex().flex_col().rounded_xl().bg(self.colors.panel);
        for (index, row) in rows.into_iter().enumerate() {
            if index > 0 {
                group = group.child(div().ml(px(48.)).mr_4().h(px(1.)).bg(self.colors.line));
            }
            group = group.child(
                row.when(index == 0, gpui::Styled::rounded_t_xl)
                    .when(index + 1 == N, gpui::Styled::rounded_b_xl)
                    .when(
                        !self.preferences.reduced_motion && !cx.reduce_motion(),
                        |r| {
                            let top = if index == 0 { 0.75 } else { 0. };
                            let bottom = if index + 1 == N { 0.75 } else { 0. };
                            r.relative().child(self.contact_with_edges(cx, top, bottom))
                        },
                    ),
            );
        }
        group
    }
}

#[cfg(test)]
mod tests {
    use super::{
        ErrorCode, Factor, access_error, api::Platform, biometric_only, device_name,
        password_fallback, policy, read_settings,
    };

    #[test]
    fn a_new_phone_pairs_under_its_own_name() {
        let named = |name: Option<&str>| device_name(name, Platform::Android);
        assert_eq!(named(Some("Ada\u{2019}s Pixel")), "Ada\u{2019}s Pixel");
        assert_eq!(named(Some(" Pixel\u{202e}\n 8a ")), "Pixel 8a");
        assert_eq!(named(Some(&"\u{e9}".repeat(60))), "\u{e9}".repeat(40));
        for missing in [None, Some(""), Some(" \n")] {
            assert_eq!(named(missing), "Android");
            assert_eq!(device_name(missing, Platform::Ios), "iPhone");
        }
    }

    #[test]
    fn automatic_prompts_require_an_independent_biometric_unlock_method() {
        assert!(!biometric_only(&policy(0)));
        assert!(biometric_only(&policy(1)));
        assert!(!biometric_only(&policy(2)));
        assert!(biometric_only(&policy(3)));
        assert!(!biometric_only(&[]));
    }
    #[test]
    fn existing_preferences_are_read_beside_the_vault() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("preferences.json"),
            r#"{"idleSeconds":60,"deviceName":"Phone","offerAutofill":false}"#,
        )
        .unwrap();
        let settings = read_settings(dir.path().join("factorseal").to_str().unwrap());
        assert_eq!(settings["idleSeconds"], 60);
        assert_eq!(settings["deviceName"], "Phone");
        assert_eq!(settings["offerAutofill"], false);
    }
    #[test]
    fn password_and_biometric_requires_both_in_one_group() {
        assert_eq!(policy(2), vec![vec![Factor::Password, Factor::Biometric]]);
        assert_eq!(
            policy(1),
            vec![vec![Factor::Password], vec![Factor::Biometric]]
        );
    }

    #[test]
    fn access_errors_never_offer_a_password_in_place_of_a_required_factor() {
        for code in [ErrorCode::CredentialInvalidated, ErrorCode::UiUnavailable] {
            for mode in 0..=3 {
                let fallback = password_fallback(&policy(mode));
                assert_eq!(fallback, mode == 1);
                let message = access_error(code, false, fallback).unwrap();
                assert_eq!(message.contains("Use your vault password"), mode == 1);
                assert!(
                    !access_error(code, true, false)
                        .unwrap()
                        .contains("password")
                );
            }
        }
        assert!(
            access_error(ErrorCode::HardwareUnavailable, true, false)
                .unwrap()
                .contains("hardware key")
        );
        assert_eq!(access_error(ErrorCode::WeakPassword, true, false), None);
    }
}
