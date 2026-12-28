use gpui::{
    AnyElement, App, Context, Div, Entity, EventEmitter, Keystroke, SharedString, Subscription,
    Window, div, prelude::*, rems,
};
use gpui_component::{
    ActiveTheme as _, Disableable as _, IconName, IndexPath, Sizable as _, StyledExt as _,
    button::{Button, ButtonVariants as _},
    h_flex,
    kbd::Kbd,
    select::{Select, SelectEvent, SelectItem, SelectState},
    switch::Switch,
    v_flex,
};

use crate::{
    appearance::{self, Choice, TypeScale as _},
    branding::Glyph,
    controls::button,
    keymap::{self, Shortcut},
    navigation_icon::NavigationIcon,
    settings::DesktopSettings,
};

#[cfg(any(target_os = "linux", target_os = "macos"))]
mod sudo;

#[derive(Clone, Debug, PartialEq)]
enum Value {
    Theme(Choice),
    Scale(u16),
    Text(Option<u16>),
    Font(Option<String>),
    Idle(u64),
    Maximum(u64),
}

impl Value {
    fn label(&self) -> SharedString {
        match self {
            Self::Theme(choice) => choice.label().into(),
            Self::Scale(value) => format!("{value}%").into(),
            Self::Text(Some(value)) => format!("{value} px").into(),
            Self::Font(Some(value)) => value.clone().into(),
            Self::Text(None) | Self::Font(None) => "System default".into(),
            Self::Idle(seconds) | Self::Maximum(seconds) => {
                if seconds.is_multiple_of(3600) {
                    let hours = seconds / 3600;
                    format!("{hours} {}", if hours == 1 { "hour" } else { "hours" }).into()
                } else if seconds.is_multiple_of(60) {
                    let minutes = seconds / 60;
                    format!(
                        "{minutes} {}",
                        if minutes == 1 { "minute" } else { "minutes" }
                    )
                    .into()
                } else {
                    format!(
                        "{} minutes",
                        std::time::Duration::from_secs(*seconds).as_secs_f64() / 60.
                    )
                    .into()
                }
            }
        }
    }

    fn apply(&self, settings: &mut DesktopSettings) {
        match self {
            Self::Theme(value) => settings.theme = *value,
            Self::Scale(value) => settings.ui_scale = *value,
            Self::Text(value) => settings.text_size = *value,
            Self::Font(value) => settings.font.clone_from(value),
            Self::Idle(value) => settings.idle_seconds = *value,
            Self::Maximum(value) => settings.maximum_seconds = *value,
        }
    }
}

#[derive(Clone)]
struct Item(Value);

impl SelectItem for Item {
    type Value = Value;

    fn title(&self) -> SharedString {
        self.0.label()
    }

    fn value(&self) -> &Value {
        &self.0
    }
}

type Control = Entity<SelectState<Vec<Item>>>;

pub(crate) struct BrowserRow {
    pub(crate) name: &'static str,
    pub(crate) icon: gpui_component::Icon,
    pub(crate) state: SharedString,
    pub(crate) install: Option<AnyElement>,
}

pub(crate) struct Browsers {
    pub(crate) rows: Vec<BrowserRow>,
    pub(crate) notes: Vec<&'static str>,
    pub(crate) error: Option<&'static str>,
    pub(crate) paired: Vec<AnyElement>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Section {
    Appearance,
    Security,
    Shortcuts,
    Browsers,
    Diagnostics,
}

impl Section {
    pub(crate) fn visible(browsers: bool) -> Vec<Self> {
        [Self::Appearance, Self::Security, Self::Shortcuts]
            .into_iter()
            .chain(browsers.then_some(Self::Browsers))
            .chain(cfg!(not(target_family = "wasm")).then_some(Self::Diagnostics))
            .collect()
    }

    pub(crate) fn label(self) -> &'static str {
        match self {
            Self::Appearance => "Appearance",
            Self::Security => "Security",
            Self::Shortcuts => "Shortcuts",
            Self::Browsers => "Browser extensions",
            Self::Diagnostics => "Diagnostics",
        }
    }

    pub(crate) fn icon(self) -> NavigationIcon {
        match self {
            Self::Appearance => NavigationIcon::Palette,
            Self::Security => NavigationIcon::Lock,
            Self::Shortcuts => NavigationIcon::Keyboard,
            Self::Browsers => NavigationIcon::Globe,
            Self::Diagnostics => NavigationIcon::Bug,
        }
    }
}

pub(crate) struct ReportIssue;

impl EventEmitter<ReportIssue> for SettingsView {}

pub(crate) struct ShortcutsChanged;

impl EventEmitter<ShortcutsChanged> for SettingsView {}

struct Recording {
    shortcut: Shortcut,
    rejected: Option<Keystroke>,
    _keys: Subscription,
}

enum Recorded {
    Ignored,
    Cancelled,
    Rejected,
    Saved(DesktopSettings),
}

fn record(shortcut: Shortcut, keystroke: &Keystroke, settings: &DesktopSettings) -> Recorded {
    if matches!(
        keystroke.key.as_str(),
        "shift" | "control" | "alt" | "platform" | "function"
    ) {
        return Recorded::Ignored;
    }
    if keystroke.key == "escape" && !keystroke.modifiers.modified() {
        return Recorded::Cancelled;
    }
    if !keymap::usable(keystroke) {
        return Recorded::Rejected;
    }
    if keymap::clash(shortcut, keystroke, &settings.shortcuts).is_some()
        || (shortcut.works_in_text_fields() && keymap::edits_text(keystroke))
    {
        return Recorded::Rejected;
    }
    let mut changed = settings.clone();
    let defaults: Vec<_> = shortcut.keys(&std::collections::BTreeMap::new());
    if defaults.len() == 1 && keymap::same(&defaults[0], keystroke) {
        changed.shortcuts.remove(shortcut.id());
    } else {
        changed.shortcuts.insert(
            shortcut.id().to_owned(),
            keystroke.unparse(keymap::host_os()),
        );
    }
    Recorded::Saved(changed)
}

pub(crate) struct SettingsView {
    section: Section,
    controls: Vec<Control>,
    error: Option<&'static str>,
    recording: Option<Recording>,
    export_busy: bool,
    export_complete: bool,
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    sudo: sudo::Enrollment,
    _subscriptions: Vec<Subscription>,
}

fn values(settings: &DesktopSettings) -> [Value; 6] {
    [
        Value::Theme(settings.theme),
        Value::Scale(settings.ui_scale),
        Value::Text(settings.text_size),
        Value::Font(settings.font.clone()),
        Value::Idle(settings.idle_seconds),
        Value::Maximum(settings.maximum_seconds),
    ]
}

fn options(cx: &App) -> [Vec<Value>; 6] {
    let mut fonts = cx.text_system().all_font_names();
    fonts.sort_unstable();
    fonts.dedup();
    [
        Choice::all().map(Value::Theme).collect(),
        [80, 90, 100, 110, 125, 150, 175, 200]
            .into_iter()
            .map(Value::Scale)
            .collect(),
        std::iter::once(Value::Text(None))
            .chain(
                [12, 14, 16, 18, 20, 24]
                    .into_iter()
                    .map(|size| Value::Text(Some(size))),
            )
            .collect(),
        std::iter::once(Value::Font(None))
            .chain(fonts.into_iter().map(|font| Value::Font(Some(font))))
            .collect(),
        [60, 300, 900, 1800, 3600]
            .into_iter()
            .map(Value::Idle)
            .collect(),
        [900, 3600, 14_400, 28_800, 86_400]
            .into_iter()
            .map(Value::Maximum)
            .collect(),
    ]
}

impl SettingsView {
    pub(crate) fn new(window: &mut Window, cx: &mut Context<Self>) -> Self {
        let current = values(appearance::current(cx));
        let controls: Vec<_> = options(cx)
            .into_iter()
            .zip(current)
            .map(|(mut options, selected)| {
                if !options.contains(&selected) {
                    options.push(selected.clone());
                }
                let index = options
                    .iter()
                    .position(|value| value == &selected)
                    .map(|index| IndexPath::default().row(index));
                cx.new(|cx| {
                    SelectState::new(
                        options.into_iter().map(Item).collect::<Vec<_>>(),
                        index,
                        window,
                        cx,
                    )
                    .searchable(true)
                })
            })
            .collect();
        let theme_changed = cfg!(target_family = "wasm").then(|| {
            cx.observe_global_in::<gpui_component::theme::Theme>(window, |view, window, cx| {
                view.sync_controls(window, cx);
            })
        });
        let subscriptions = controls
            .iter()
            .map(|control| {
                cx.subscribe_in(
                    control,
                    window,
                    |view, _, event: &SelectEvent<Vec<Item>>, window, cx| {
                        if let SelectEvent::Confirm(Some(value)) = event {
                            let mut settings = appearance::current(cx).clone();
                            value.apply(&mut settings);
                            view.save(settings, window, cx);
                        }
                    },
                )
            })
            .chain(theme_changed)
            .collect();
        Self {
            section: Section::Appearance,
            controls,
            error: None,
            recording: None,
            export_busy: false,
            export_complete: false,
            #[cfg(any(target_os = "linux", target_os = "macos"))]
            sudo: sudo::Enrollment::default(),
            _subscriptions: subscriptions,
        }
    }

    pub(crate) fn section(&self, browsers: bool) -> Section {
        if Section::visible(browsers).contains(&self.section) {
            self.section
        } else {
            Section::Appearance
        }
    }

    pub(crate) fn set_section(&mut self, section: Section, cx: &mut Context<Self>) {
        self.section = section;
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        if section == Section::Security {
            self.load_sudo_enrollment(cx);
        }
        self.error = None;
        self.recording = None;
        cx.notify();
    }

    fn save(&mut self, settings: DesktopSettings, window: &mut Window, cx: &mut Context<Self>) {
        self.error = if settings.idle_seconds > settings.maximum_seconds {
            Some("The inactivity time cannot be longer than the maximum time unsealed.")
        } else if let Err(error) = appearance::update(settings, cx) {
            factorseal::diagnostics::event("desktop", "save_settings", "error");
            eprintln!("could not save desktop settings: {error:#}");
            Some("Could not save settings.")
        } else {
            None
        };
        if self.error.is_some() {
            self.sync_controls(window, cx);
        }
        cx.notify();
    }

    fn sync_controls(&self, window: &mut Window, cx: &mut Context<Self>) {
        for (control, value) in self.controls.iter().zip(values(appearance::current(cx))) {
            control.update(cx, |control, cx| {
                control.set_selected_value(&value, window, cx);
            });
        }
    }

    fn default_appearance(settings: &DesktopSettings) -> DesktopSettings {
        let defaults = DesktopSettings::default();
        DesktopSettings {
            theme: defaults.theme,
            ui_scale: defaults.ui_scale,
            text_size: defaults.text_size,
            font: defaults.font,
            reduced_motion: defaults.reduced_motion,
            website_icons: defaults.website_icons,
            ..settings.clone()
        }
    }

    fn reset_button(cx: &mut Context<Self>) -> Button {
        let current = appearance::current(cx);
        button("reset-appearance")
            .icon(IconName::Undo2)
            .label("Reset to defaults")
            .disabled(*current == Self::default_appearance(current))
            .on_click(cx.listener(|view, _, window, cx| {
                let settings = Self::default_appearance(appearance::current(cx));
                view.save(settings, window, cx);
                view.sync_controls(window, cx);
            }))
    }

    fn select(&self, label: &'static str, index: usize, cx: &App) -> impl IntoElement {
        let theme = cx.theme();
        div()
            .id(("settings-select", index))
            .w(rems(18.))
            .max_w_full()
            .flex_none()
            .rounded(theme.radius)
            .hover(|style| {
                style.shadow(vec![
                    gpui::BoxShadow::new(gpui::px(0.), gpui::px(0.), theme.muted_foreground)
                        .spread_radius(gpui::px(1.)),
                ])
            })
            .child(
                Select::new(&self.controls[index])
                    .accessibility_label(label)
                    .search_placeholder(label)
                    .border_color(theme.transparent)
                    .w_full(),
            )
    }

    fn switch(
        id: &'static str,
        label: &'static str,
        checked: bool,
        apply: fn(&mut DesktopSettings, bool),
        cx: &mut Context<Self>,
    ) -> crate::controls::ToggleFrame {
        crate::controls::toggle_frame(
            format!("{id}-frame"),
            Switch::new(id)
                .accessibility_label(label)
                .checked(checked)
                .on_click(cx.listener(move |view, checked: &bool, window, cx| {
                    let mut settings = appearance::current(cx).clone();
                    apply(&mut settings, *checked);
                    view.save(settings, window, cx);
                })),
        )
    }

    fn setting(label: &'static str, control: impl IntoElement, cx: &App) -> Div {
        crate::controls::detail_row()
            .justify_between()
            .flex_wrap()
            .gap_y_1()
            .child(
                div()
                    .min_w_0()
                    .text_color(cx.theme().muted_foreground)
                    .child(label),
            )
            .child(control)
    }

    fn list(rows: impl IntoIterator<Item = Div>, cx: &App) -> Div {
        let border = cx.theme().border;
        v_flex().w_full().children(
            rows.into_iter()
                .map(move |row| row.border_b_1().border_color(border)),
        )
    }

    fn note(text: impl IntoElement, cx: &App) -> Div {
        div()
            .text_body()
            .text_color(cx.theme().muted_foreground)
            .child(text)
    }

    fn appearance_rows(&self, cx: &mut Context<Self>) -> Vec<Div> {
        let reduced_motion = appearance::current(cx).reduced_motion;
        let website_icons = appearance::current(cx).website_icons;
        [
            Self::setting("Theme", self.select("Theme", 0, cx), cx),
            Self::setting("UI scale", self.select("UI scale", 1, cx), cx),
            Self::setting("Text size", self.select("Text size", 2, cx), cx),
            Self::setting("Font", self.select("Font", 3, cx), cx),
            Self::setting(
                "Reduced motion",
                Self::switch(
                    "reduced-motion",
                    "Reduced motion",
                    reduced_motion,
                    |settings, value| settings.reduced_motion = value,
                    cx,
                ),
                cx,
            ),
        ]
        .into_iter()
        .chain(cfg!(not(target_family = "wasm")).then(|| {
            Self::setting(
                "Show website icons",
                Self::switch(
                    "website-icons",
                    "Show website icons",
                    website_icons,
                    |settings, value| settings.website_icons = value,
                    cx,
                ),
                cx,
            )
        }))
        .collect()
    }

    fn security_rows(&self, cx: &App) -> Vec<Div> {
        vec![
            Self::setting(
                "Seal after inactivity",
                self.select("Seal after inactivity", 4, cx),
                cx,
            ),
            Self::setting(
                "Maximum time unsealed",
                self.select("Maximum time unsealed", 5, cx),
                cx,
            ),
        ]
    }

    fn crash_reports_row(cx: &mut Context<Self>) -> Div {
        let checked = appearance::current(cx).automatic_crash_reports;
        Self::setting(
            "Automatically send crash reports",
            Self::switch(
                "automatic-crash-reports",
                "Automatically send crash reports",
                checked,
                |settings, value| settings.automatic_crash_reports = value,
                cx,
            ),
            cx,
        )
    }

    fn diagnostics_text() -> [&'static str; 3] {
        [
            "Crash reports include recent actions, timings and backtraces, but never secret values or panic messages. Saved reports can still be exported.",
            if crate::crash_reporting::configured() {
                "When automatic reporting is on, crash reports from Desktop and its vault helper are sent in the background, including reports saved before a restart."
            } else {
                "Reports cannot be sent right now. They stay on this computer."
            },
            "Report an issue opens a form where you describe what went wrong. Sending it includes recent logs, even when automatic crash reports are off.",
        ]
    }

    fn export_button(&self, cx: &mut Context<Self>) -> Button {
        crate::controls::status_button(
            "export-diagnostics",
            "Export diagnostics…",
            "Exporting…",
            self.export_busy,
        )
        .icon(Glyph::Download)
        .disabled(self.export_busy)
        .on_click(cx.listener(|view, _, _, cx| view.export_diagnostics(cx)))
    }

    fn report_button(cx: &mut Context<Self>) -> Button {
        button("report-issue-from-settings")
            .icon(Glyph::Bug)
            .label("Report an issue")
            .on_click(cx.listener(|_, _, _, cx| cx.emit(ReportIssue)))
    }

    fn export_status(&self, cx: &App) -> Option<Div> {
        self.export_complete.then(|| {
            Self::note(
                "Diagnostics exported. Review the file before sharing it.",
                cx,
            )
        })
    }

    fn browser_rows(rows: Vec<BrowserRow>, cx: &App) -> Vec<Div> {
        let muted = cx.theme().muted_foreground;
        rows.into_iter()
            .map(|row| {
                crate::controls::detail_row()
                    .flex_wrap()
                    .gap_y_1()
                    .child(
                        crate::controls::detail_label()
                            .flex()
                            .items_center()
                            .gap_2()
                            .text_color(muted)
                            .child(row.icon.size(rems(1.)))
                            .child(row.name),
                    )
                    .child(div().flex_1().child(row.state))
                    .children(row.install)
            })
            .collect()
    }

    fn browser_notes(notes: Vec<&'static str>, error: Option<&'static str>, cx: &App) -> Div {
        v_flex()
            .gap_2()
            .children(notes.into_iter().map(|note| Self::note(note, cx)))
            .children(
                error.map(|error| div().text_body().text_color(cx.theme().danger).child(error)),
            )
    }

    fn paired_rows(paired: Vec<AnyElement>) -> Vec<Div> {
        paired
            .into_iter()
            .map(|button| h_flex().w_full().py_2().child(button))
            .collect()
    }

    fn diagnostics(&self, cx: &mut Context<Self>) -> Div {
        let crash_reports = Self::crash_reports_row(cx);
        let export = self.export_button(cx);
        v_flex()
            .gap_3()
            .child(crash_reports)
            .children(Self::diagnostics_text().map(|text| Self::note(text, cx)))
            .child(
                h_flex()
                    .flex_wrap()
                    .gap_3()
                    .items_center()
                    .child(export)
                    .child(Self::report_button(cx))
                    .children(self.export_status(cx)),
            )
    }

    fn browsers(browsers: Browsers, cx: &App) -> Div {
        v_flex()
            .gap_3()
            .child(Self::list(Self::browser_rows(browsers.rows, cx), cx))
            .child(Self::browser_notes(browsers.notes, browsers.error, cx))
            .when(!browsers.paired.is_empty(), |panel| {
                panel
                    .child(
                        div()
                            .pt_3()
                            .font_semibold()
                            .child("Paired browser profiles"),
                    )
                    .child(Self::list(Self::paired_rows(browsers.paired), cx))
            })
    }

    pub(crate) fn content(
        &mut self,
        browsers: Option<Browsers>,
        protection: AnyElement,
        cx: &mut Context<Self>,
    ) -> Div {
        let content = match self.section(browsers.is_some()) {
            Section::Appearance => v_flex()
                .gap_3()
                .child(v_flex().w_full().children(self.appearance_rows(cx)))
                .when(cfg!(not(target_family = "wasm")), |panel| {
                    panel.child(Self::note(
                        "Icons are fetched from DuckDuckGo by website name and kept only while the vault is unsealed.",
                        cx,
                    ))
                })
                .child(h_flex().child(Self::reset_button(cx))),
            Section::Security => v_flex()
                .gap_3()
                .child(v_flex().w_full().children(self.security_rows(cx)))
                .child(Self::note(
                    "Applies the next time you unseal the vault.",
                    cx,
                ))
                .child(h_flex().text_body().child(protection)),
            Section::Shortcuts => self.shortcuts(cx),
            Section::Browsers => browsers.map_or_else(div, |browsers| Self::browsers(browsers, cx)),
            Section::Diagnostics => self.diagnostics(cx),
        };
        let danger = cx.theme().danger;
        content.w_full().when_some(self.error, |content, error| {
            content.child(div().text_color(danger).child(error))
        })
    }

    fn start_recording(&mut self, shortcut: Shortcut, window: &mut Window, cx: &mut Context<Self>) {
        let view = cx.entity().downgrade();
        let home = window.window_handle();
        let keys = cx.intercept_keystrokes(move |event, window, cx| {
            if window.window_handle() != home {
                return;
            }
            cx.stop_propagation();
            let keystroke = event.keystroke.clone();
            let _ = view.update(cx, |view, cx| view.recorded(&keystroke, window, cx));
        });
        self.recording = Some(Recording {
            shortcut,
            rejected: None,
            _keys: keys,
        });
        cx.notify();
    }

    fn recorded(&mut self, keystroke: &Keystroke, window: &mut Window, cx: &mut Context<Self>) {
        let Some(recording) = &mut self.recording else {
            return;
        };
        match record(recording.shortcut, keystroke, appearance::current(cx)) {
            Recorded::Ignored => return,
            Recorded::Cancelled => self.recording = None,
            Recorded::Rejected => recording.rejected = Some(keystroke.clone()),
            Recorded::Saved(settings) => {
                self.recording = None;
                self.save_shortcuts(settings, window, cx);
            }
        }
        cx.notify();
    }

    fn save_shortcuts(
        &mut self,
        settings: DesktopSettings,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.save(settings, window, cx);
        cx.emit(ShortcutsChanged);
    }

    fn reset_shortcut(
        &mut self,
        shortcut: Option<Shortcut>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let mut settings = appearance::current(cx).clone();
        match shortcut {
            Some(shortcut) => {
                if let Some((keystroke, _)) = keymap::reset_clash(shortcut, &settings.shortcuts) {
                    self.start_recording(shortcut, window, cx);
                    if let Some(recording) = &mut self.recording {
                        recording.rejected = Some(keystroke);
                    }
                    return;
                }
                settings.shortcuts.remove(shortcut.id());
            }
            None => settings.shortcuts.clear(),
        }
        self.recording = None;
        self.save_shortcuts(settings, window, cx);
    }

    fn shortcut_row(&self, shortcut: Shortcut, cx: &mut Context<Self>) -> Div {
        let overrides = &appearance::current(cx).shortcuts;
        let keys = shortcut.keys(overrides);
        let changed = shortcut.changed(overrides);
        let recording = self
            .recording
            .as_ref()
            .filter(|recording| recording.shortcut == shortcut);
        let theme = cx.theme().clone();
        let id = shortcut.id();
        let field = h_flex()
            .id(SharedString::from(format!("shortcut-{id}")))
            .w(rems(11.))
            .h_8()
            .px_2()
            .gap_1()
            .items_center()
            .rounded_md()
            .border_1()
            .border_color(theme.transparent)
            .bg(crate::theming::input_background(cx))
            .text_body()
            .text_color(theme.muted_foreground);
        let field = if let Some(recording) = recording {
            let rejected = recording.rejected.clone();
            field
                .border_color(if rejected.is_some() {
                    theme.danger
                } else {
                    theme.ring
                })
                .map(|field| match rejected {
                    Some(keystroke) => field.child(
                        Kbd::new(keystroke)
                            .text_color(theme.danger)
                            .bg(theme.danger.opacity(0.1)),
                    ),
                    None => field.child("Press a shortcut"),
                })
                .on_mouse_down_out(cx.listener(|view, _, _, cx| {
                    view.recording = None;
                    cx.notify();
                }))
        } else {
            field
                .cursor_pointer()
                .hover(|field| field.border_color(theme.muted_foreground))
                .map(|field| {
                    if keys.is_empty() {
                        field.child("None")
                    } else {
                        field.children(keys.into_iter().map(Kbd::new))
                    }
                })
                .on_click(cx.listener(move |view, _, window, cx| {
                    view.start_recording(shortcut, window, cx);
                }))
        };
        let control = h_flex()
            .gap_2()
            .items_center()
            .when(changed && recording.is_none(), |control| {
                control.child(
                    button(SharedString::from(format!("reset-shortcut-{id}")))
                        .ghost()
                        .small()
                        .icon(IconName::Undo2)
                        .tooltip("Use the default")
                        .on_click(cx.listener(move |view, _, window, cx| {
                            view.reset_shortcut(Some(shortcut), window, cx);
                        })),
                )
            })
            .child(field);
        Self::setting(shortcut.label(), control, cx)
    }

    fn shortcuts(&self, cx: &mut Context<Self>) -> Div {
        let unchanged = appearance::current(cx).shortcuts.is_empty();
        let rows: Vec<_> = Shortcut::ALL
            .into_iter()
            .map(|shortcut| self.shortcut_row(shortcut, cx))
            .collect();
        v_flex()
            .gap_3()
            .child(v_flex().w_full().children(rows))
            .child(
                h_flex().child(
                    button("reset-shortcuts")
                        .icon(IconName::Undo2)
                        .label("Reset to defaults")
                        .disabled(unchanged)
                        .on_click(cx.listener(|view, _, window, cx| {
                            view.reset_shortcut(None, window, cx);
                        })),
                ),
            )
    }

    fn export_diagnostics(&mut self, cx: &mut Context<Self>) {
        self.export_busy = true;
        self.export_complete = false;
        self.error = None;
        cx.notify();
        cx.spawn(async move |view, cx| {
            let chosen = crate::file_dialog::save_file(cx, "factorseal-diagnostics.json").await;
            let result = match chosen {
                Ok(Some(path)) => Some(
                    crate::platform::unblock(move || factorseal::diagnostics::export(&path))
                        .await
                        .map_err(|_| "Could not export diagnostics. Choose a writable location and try again."),
                ),
                Ok(None) => None,
                Err(error) => Some(Err(error)),
            };
            let _ = view.update(cx, |view, cx| {
                view.export_busy = false;
                match result {
                    Some(Ok(())) => view.export_complete = true,
                    Some(Err(error)) => view.error = Some(error),
                    None => {}
                }
                cx.notify();
            });
        }).detach();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resetting_appearance_keeps_other_settings() {
        let generator = factorseal::personal::generator::Options {
            style: factorseal::personal::generator::Style::Random,
            length: 32,
            words: 18,
            digits: false,
            symbols: true,
        };
        let settings = DesktopSettings {
            device_name: Some("laptop".into()),
            theme: Choice::all()
                .find(|choice| *choice != Choice::default())
                .unwrap(),
            ui_scale: 150,
            text_size: Some(18),
            font: Some("Inter".into()),
            reduced_motion: true,
            website_icons: false,
            automatic_crash_reports: false,
            idle_seconds: 60,
            maximum_seconds: 900,
            generator,
            panes: crate::settings::PaneSizes::default(),
            window: None,
            page: None,
            shortcuts: std::collections::BTreeMap::from([("undo".to_owned(), "alt-u".to_owned())]),
        };
        assert_eq!(
            SettingsView::default_appearance(&settings),
            DesktopSettings {
                device_name: Some("laptop".into()),
                automatic_crash_reports: false,
                idle_seconds: 60,
                maximum_seconds: 900,
                generator,
                shortcuts: std::collections::BTreeMap::from([(
                    "undo".to_owned(),
                    "alt-u".to_owned(),
                )]),
                ..DesktopSettings::default()
            }
        );
    }

    #[test]
    fn browser_extensions_tab_shows_only_when_available() {
        let sections = Section::visible;
        assert_eq!(
            sections(false),
            [
                Section::Appearance,
                Section::Security,
                Section::Shortcuts,
                Section::Diagnostics
            ]
        );
        assert_eq!(
            sections(true),
            [
                Section::Appearance,
                Section::Security,
                Section::Shortcuts,
                Section::Browsers,
                Section::Diagnostics
            ]
        );
    }
}
