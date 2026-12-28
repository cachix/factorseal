use super::*;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(in crate::ui) enum Timer {
    Idle,
    Session,
    Clipboard,
}

impl Timer {
    fn title(self) -> &'static str {
        match self {
            Self::Idle => "After inactivity",
            Self::Session => "Maximum session",
            Self::Clipboard => "Clear copied values",
        }
    }

    fn hint(self) -> &'static str {
        match self {
            Self::Idle => "Seal the vault when you haven’t used it for this long.",
            Self::Session => "Seal the vault after this much time, even while you’re using it.",
            Self::Clipboard => "Remove a copied value from the clipboard after this long.",
        }
    }

    fn seconds(self, timers: Timers) -> u64 {
        match self {
            Self::Idle => timers.lease.idle_seconds,
            Self::Session => timers.lease.maximum_seconds,
            Self::Clipboard => timers.clipboard_seconds,
        }
    }

    fn choices(self) -> [u64; 5] {
        match self {
            Self::Idle => [60, 300, 900, 1800, 3600],
            Self::Session => [900, 3600, 14400, 28800, 86400],
            Self::Clipboard => [10, 20, 30, 60, 120],
        }
    }

    fn valid(self, timers: Timers, value: u64) -> bool {
        match self {
            Self::Idle => value <= timers.lease.maximum_seconds,
            Self::Session => value >= timers.lease.idle_seconds,
            Self::Clipboard => true,
        }
    }

    fn set(self, timers: &mut Timers, value: u64) {
        match self {
            Self::Idle => timers.lease.idle_seconds = value,
            Self::Session => timers.lease.maximum_seconds = value,
            Self::Clipboard => timers.clipboard_seconds = value,
        }
    }
}

fn unlock_method(groups: &[Vec<Factor>]) -> Option<&'static str> {
    use Factor::{Biometric, Password};
    match groups {
        [one] => match one.as_slice() {
            [Password] => Some("Password only"),
            [Biometric] => Some("Biometrics only"),
            [Password, Biometric] | [Biometric, Password] => Some("Password and biometrics"),
            _ => None,
        },
        [a, b]
            if matches!(
                (a.as_slice(), b.as_slice()),
                ([Password], [Biometric]) | ([Biometric], [Password])
            ) =>
        {
            Some("Password or biometrics")
        }
        _ => None,
    }
}

fn duration_label(seconds: u64) -> String {
    for (unit, name) in [(3600, "hour"), (60, "minute"), (1, "second")] {
        if seconds.is_multiple_of(unit) {
            let count = seconds / unit;
            return format!("{count} {name}{}", if count == 1 { "" } else { "s" });
        }
    }
    unreachable!()
}

impl Mobile {
    fn timer_row(&self, timer: Timer, cx: &mut Context<Self>) -> Stateful<Div> {
        let value = duration_label(timer.seconds(self.timers));
        let icon = match timer {
            Timer::Idle => controls::CLOCK,
            Timer::Session => controls::LOCK,
            Timer::Clipboard => controls::COPY,
        };
        self.preference(
            timer.title(),
            icon,
            move |this, _| this.menu = Some(Menu::Timer(timer)),
            cx,
        )
        .aria_label(format!("{}, {value}", timer.title()))
        .child(div().flex_1().min_w_0().child(timer.title()))
        .child(
            div()
                .flex_none()
                .text_sm()
                .text_color(self.colors.muted)
                .child(value),
        )
        .child(self.chevron())
    }

    pub(in crate::ui) fn timer_picker(
        &self,
        timer: Timer,
        cx: &mut Context<Self>,
    ) -> Stateful<Div> {
        let current = timer.seconds(self.timers);
        let mut choices = timer.choices().to_vec();
        if !choices.contains(&current) {
            choices.push(current);
            choices.sort_unstable();
        }
        let mut sheet = div()
            .id("timer-picker")
            .flex()
            .flex_col()
            .occlude()
            .w_full()
            .max_h(gpui::relative(0.9))
            .overflow_y_scroll()
            .restrict_scroll_to_axis()
            .bg(self.colors.bg)
            .rounded_t_2xl()
            .px_4()
            .pb_4()
            .child(self.grip(cx))
            .child(
                div()
                    .flex()
                    .items_center()
                    .justify_between()
                    .pl_3()
                    .child(
                        div()
                            .text_xl()
                            .font_weight(FontWeight::SEMIBOLD)
                            .say(timer.title()),
                    )
                    .child(self.icon_button(
                        "close-timer",
                        "Close",
                        controls::CLOSE,
                        |this, _, cx| this.dismiss_sheet(cx),
                        cx,
                    )),
            );
        sheet = sheet.child(self.caption(timer.hint()).px_3().pb_3());
        for value in choices {
            if !timer.valid(self.timers, value) {
                continue;
            }
            let selected = current == value;
            sheet = sheet.child(
                self.quiet(
                    ("seal-time", value),
                    duration_label(value),
                    move |this, _, cx| {
                        if timer.valid(this.timers, value) {
                            timer.set(&mut this.timers, value);
                            this.save_settings();
                        }
                        this.dismiss_sheet(cx);
                    },
                    cx,
                )
                .min_h(px(54.))
                .justify_between()
                .aria_toggled(if selected {
                    Toggled::True
                } else {
                    Toggled::False
                })
                .when(selected, |b| {
                    b.bg(self.colors.panel).child(
                        svg()
                            .data(controls::CHECK)
                            .size(px(20.))
                            .text_color(self.colors.fg),
                    )
                }),
            );
        }
        self.sheet(sheet, cx)
    }

    pub(in crate::ui) fn section_title(&self, label: &'static str) -> Div {
        self.caption(label).pt_3().font_weight(FontWeight::SEMIBOLD)
    }

    pub(in crate::ui) fn caption(&self, label: impl Into<SharedString>) -> Div {
        div().text_sm().text_color(self.colors.muted).say(label)
    }

    fn security(&self, mut page: Div, cx: &mut Context<Self>) -> Div {
        if let Some(method) = self.status.as_ref().and_then(|s| unlock_method(&s.groups)) {
            page = page
                .child(self.section_title("Unlock"))
                .child(self.caption(method));
        }
        if self
            .status
            .as_ref()
            .is_some_and(|s| biometric_only(&s.groups))
        {
            let prompt = self.toggle(
                "Prompt on open",
                "Use biometrics when available",
                controls::PRINT,
                self.preferences.automatic_biometrics,
                |this| {
                    this.preferences.automatic_biometrics = !this.preferences.automatic_biometrics;
                },
                cx,
            );
            page = page.child(self.group([prompt], cx));
        }
        page = page
            .child(self.section_title("Seal automatically"))
            .child(self.group(
                [
                    self.timer_row(Timer::Idle, cx),
                    self.timer_row(Timer::Session, cx),
                ],
                cx,
            ))
            .child(self.caption("Timer changes apply on next unlock. Leaving the app or turning off the screen also seals the vault."))
            .child(self.section_title("Clipboard"))
            .child(self.group([self.timer_row(Timer::Clipboard, cx)], cx))
            .child(self.caption("Sealing the vault yourself or locking the screen clears them at once."));
        if let Some(hardware) = self
            .status
            .as_ref()
            .and_then(|s| hardware(s.backend.as_deref()?))
        {
            let more = self
                .preference(
                    "How protection works",
                    controls::SHIELD,
                    |this, _| {
                        if !native::open_website("https://factorseal.dev/security") {
                            this.message("Could not open this website.");
                        }
                    },
                    cx,
                )
                .child(div().flex_1().min_w_0().child("How protection works"))
                .child(self.external());
            page = page
                .child(self.section_title("Device key"))
                .child(self.caption(format!(
                    "Stored in {hardware}. A copy of the vault files cannot be unlocked on another device."
                )))
                .child(self.group([more], cx));
        }
        page
    }

    pub(in crate::ui) fn toggle(
        &self,
        title: &'static str,
        detail: &'static str,
        icon: &'static [u8],
        enabled: bool,
        action: impl Fn(&mut Self) + 'static,
        cx: &mut Context<Self>,
    ) -> Stateful<Div> {
        // The thumb stretches towards the other side while it is held.
        let stretch = if self.motion.pressed(&title.into()) {
            5.
        } else {
            0.
        };
        let thumb = div()
            .id(format!("switch-{title}"))
            .relative()
            .left(px(if enabled { 16. - stretch } else { 0. }))
            .w(px(20. + stretch))
            .h(px(20.))
            .rounded_full()
            .bg(self.colors.bg)
            .when(
                !self.preferences.reduced_motion && !cx.reduce_motion(),
                |v| {
                    let snap = || gpui::Motion::spring(motion::SNAP);
                    v.transitions(|t| t.left(snap()).w(snap()))
                },
            );
        let track = div()
            .id(format!("track-{title}"))
            .w(px(44.))
            .h(px(28.))
            .rounded_full()
            .flex_none()
            .flex()
            .items_center()
            .pl(px(4.))
            .bg(if enabled {
                self.colors.fg
            } else {
                self.colors.muted.opacity(0.42)
            })
            .when(
                !self.preferences.reduced_motion && !cx.reduce_motion(),
                |v| v.transitions(|t| t.bg(motion::quick())),
            )
            .child(thumb);
        self.preference(
            title,
            icon,
            move |this, _| {
                action(this);
                this.save_settings();
            },
            cx,
        )
        .py_3()
        .aria_toggled(if enabled {
            Toggled::True
        } else {
            Toggled::False
        })
        .child(
            div()
                .flex_1()
                .min_w_0()
                .flex()
                .flex_col()
                .gap_1()
                .child(title)
                .when(!detail.is_empty(), |d| d.child(self.caption(detail))),
        )
        .child(track)
    }

    fn appearance(&self, body: Div, cx: &mut Context<Self>) -> Div {
        let selected = match self.preferences.dark {
            None => 0,
            Some(false) => 1,
            Some(true) => 2,
        };
        let group = self.segments(
            "theme",
            ["System", "Light", "Dark"],
            selected,
            |this, index, _, _| {
                this.preferences.dark = [None, Some(false), Some(true)][index];
                this.save_settings();
            },
            cx,
        );
        let motion = self.toggle(
            "Reduce motion",
            "Limit screen transitions",
            controls::LINES,
            self.preferences.reduced_motion,
            |this| this.preferences.reduced_motion = !this.preferences.reduced_motion,
            cx,
        );
        // Only Android 12 and later share a wallpaper palette.
        let system = color::system().is_some().then(|| {
            self.group(
                [self.toggle(
                    "System colors",
                    "Use your wallpaper colors",
                    controls::PALETTE,
                    self.preferences.system_colors,
                    |this| this.preferences.system_colors = !this.preferences.system_colors,
                    cx,
                )],
                cx,
            )
        });
        body.child(self.section_title("Color scheme"))
            .child(group)
            .children(system)
            .child(self.section_title("Motion"))
            .child(self.group([motion], cx))
    }

    pub(in crate::ui) fn settings_screen(&self, pane: Pane, cx: &mut Context<Self>) -> Div {
        let body = div().flex().flex_col().gap_3();
        match pane {
            Pane::Security => self.security(body, cx),
            Pane::Appearance => self.appearance(body, cx),
            Pane::Generator => self.generator_settings(body, cx),
        }
    }

    fn generator_settings(&self, body: Div, cx: &mut Context<Self>) -> Div {
        body.child(self.generator_panel(super::super::generator::Target::Settings, cx))
    }

    pub(in crate::ui) fn preference(
        &self,
        name: &'static str,
        icon: &'static [u8],
        action: impl Fn(&mut Self, &mut Context<Self>) + 'static,
        cx: &mut Context<Self>,
    ) -> Stateful<Div> {
        let line = self.colors.line;
        div()
            .id(name)
            .role(Role::Button)
            .aria_label(name)
            .flex()
            .items_center()
            .px_4()
            .py_2()
            .gap_3()
            .min_h(px(56.))
            .bg(self.colors.panel)
            .active(move |style| style.bg(line))
            .child(
                svg()
                    .data(icon)
                    .flex_none()
                    .size(px(20.))
                    .text_color(self.colors.fg),
            )
            .on_click(cx.listener(move |this, _, _, cx| {
                if !this.busy && this.epoch == EPOCH.load(Ordering::Acquire) {
                    this.last_input = Instant::now();
                    action(this, cx);
                    cx.notify();
                }
            }))
    }

    fn chevron(&self) -> impl IntoElement + use<> {
        svg()
            .data(CHEVRON)
            .flex_none()
            .size(px(17.))
            .text_color(self.colors.muted)
    }

    fn external(&self) -> impl IntoElement + use<> {
        svg()
            .data(controls::EXTERNAL)
            .flex_none()
            .size(px(17.))
            .text_color(self.colors.muted)
    }

    pub(in crate::ui) fn setting_row(
        &self,
        name: &'static str,
        icon: &'static [u8],
        action: impl Fn(&mut Self, &mut Context<Self>) + 'static,
        cx: &mut Context<Self>,
    ) -> Stateful<Div> {
        self.preference(name, icon, action, cx)
            .child(div().flex_1().min_w_0().child(name))
            .child(self.chevron())
    }

    pub(in crate::ui) fn more_screen(&self, cx: &mut Context<Self>) -> Div {
        let mut pane_row = |pane: Pane, icon| {
            self.setting_row(
                pane.title(),
                icon,
                move |this, _| this.page = Page::Settings(pane),
                cx,
            )
        };
        let security = pane_row(Pane::Security, controls::SHIELD);
        let appearance = pane_row(Pane::Appearance, controls::PALETTE);
        let generator = pane_row(Pane::Generator, controls::DICE);
        let rows = [security, appearance, generator];
        #[cfg(target_os = "android")]
        let preferences = if native::autofill_enabled() {
            // A status is not a setting. Keep the same slot and height but
            // remove the link icon, button semantics and press feedback.
            self.group(rows, cx)
                .child(div().ml(px(48.)).mr_4().h(px(1.)).bg(self.colors.line))
                .child(
                    div()
                        .flex()
                        .items_center()
                        .min_h(px(56.))
                        .px_4()
                        .gap_3()
                        .child(
                            svg()
                                .data(controls::KEY)
                                .size(px(20.))
                                .text_color(self.colors.fg),
                        )
                        .child(div().flex_1().child("Autofill"))
                        .child(self.caption("On")),
                )
        } else {
            let [security, appearance, generator] = rows;
            let setup = self
                .preference(
                    "Set up autofill",
                    controls::KEY,
                    |_, _| native::enable_autofill(),
                    cx,
                )
                .child(div().flex_1().min_w_0().child("Set up autofill"))
                .child(self.external());
            self.group([security, appearance, generator, setup], cx)
        };
        #[cfg(target_os = "android")]
        let preferences = div().flex().flex_col().gap_2().child(preferences).when(
            native::autofill_enabled() || native::autofill_offered(),
            |group| group.child(self.caption(crate::ui::autofill::CHROME).px_4()),
        );
        #[cfg(not(target_os = "android"))]
        let preferences = self.group(rows, cx);
        let tools = self.group(
            [
                self.setting_row(
                    "Activity",
                    controls::CLOCK,
                    |this, cx| {
                        this.request(Request::Activity, cx, |this, response, _, _| {
                            if let Response::Activity { entries } = response {
                                this.page = Page::Activity(entries.into());
                            }
                        });
                    },
                    cx,
                ),
                self.setting_row(
                    "Transfer credentials",
                    controls::TRANSFER,
                    |this, _| this.page = Page::Transfer(Box::new(Transfer::new(false))),
                    cx,
                ),
                self.setting_row(
                    "Back up or restore",
                    controls::DRIVE,
                    |this, _| this.page = Page::Transfer(Box::new(Transfer::new(true))),
                    cx,
                ),
            ],
            cx,
        );
        div()
            .flex()
            .flex_col()
            .gap_3()
            .child(preferences)
            .child(self.section_title("Your vault"))
            .child(tools)
    }
}

fn hardware(backend: &str) -> Option<&'static str> {
    Some(match backend {
        "secure-enclave" => "the Secure Enclave",
        "android-strongbox" => "Android StrongBox",
        // The key store does not say whether it used StrongBox.
        "android-trusted-environment" => "the Android Keystore",
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_phone_key_store_has_a_name() {
        use factorseal::vault::HardwareBackend as Backend;
        for (backend, named) in [
            (Backend::SecureEnclave, true),
            (Backend::AndroidStrongBox, true),
            (Backend::AndroidTrustedEnvironment, true),
            (Backend::Tpm, false),
        ] {
            assert_eq!(hardware(backend.as_str()).is_some(), named);
        }
    }

    #[test]
    fn security_shows_the_actual_unlock_policy() {
        for (i, label) in [
            "Password only",
            "Password or biometrics",
            "Password and biometrics",
            "Biometrics only",
        ]
        .iter()
        .enumerate()
        {
            let mut groups = policy(i);
            assert_eq!(unlock_method(&groups), Some(*label));
            groups.reverse();
            assert_eq!(unlock_method(&groups), Some(*label));
        }
        assert_eq!(unlock_method(&[]), None);
    }

    #[test]
    fn timer_choices_always_fit_the_other_limit() {
        let mut timers = Timers {
            lease: Lease {
                idle_seconds: 1800,
                maximum_seconds: 3600,
            },
            ..DEFAULT_TIMERS
        };
        for timer in [Timer::Idle, Timer::Session, Timer::Clipboard] {
            for seconds in timer.choices() {
                let mut next = timers;
                timer.set(&mut next, seconds);
                assert_eq!(timer.seconds(next), seconds);
                assert_eq!(
                    timer.valid(timers, seconds),
                    next.lease.idle_seconds <= next.lease.maximum_seconds
                );
            }
        }
        Timer::Session.set(&mut timers, 1800);
        assert!(!Timer::Idle.valid(timers, 3600));
        assert!(Timer::Idle.valid(timers, 1800));
    }
    #[test]
    fn existing_timeouts_keep_their_precision() {
        assert_eq!(duration_label(1), "1 second");
        assert_eq!(duration_label(70), "70 seconds");
        assert_eq!(duration_label(60), "1 minute");
        assert_eq!(duration_label(3600), "1 hour");
        assert_eq!(duration_label(28800), "8 hours");
    }
}
