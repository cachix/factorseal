//! One generator for the item editor and settings. A preview lives only in memory:
//! it is zeroized when its sheet closes, its pane is left or the vault seals.
use super::*;
use factorseal::personal::generator::{
    self as core, LENGTHS, Options, Strength, Style, WORD_COUNTS, WORD_STEP,
};

pub(super) struct Preview {
    password: Option<Zeroizing<String>>,
    copied: Option<Instant>,
    options: Options,
}

impl Preview {
    pub(super) fn new(options: Options) -> Self {
        Self {
            copied: None,
            password: options
                .is_valid()
                .then(|| core::generate(options).ok())
                .flatten(),
            options,
        }
    }

    /// Generate again only when the options moved on. A failed attempt waits for
    /// an explicit regenerate instead of retrying every frame.
    pub(super) fn follow(slot: &mut Option<Self>, options: Options) {
        if slot
            .as_ref()
            .is_none_or(|preview| preview.options != options)
        {
            *slot = Some(Self::new(options));
        }
    }

    pub(super) fn password(&self) -> Option<&str> {
        self.password.as_deref().map(String::as_str)
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) enum Target {
    Settings,
    Field,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) enum Measure {
    Length,
    Words,
}

// The thumb stays fully inside the touch surface at both endpoints.
const THUMB_RADIUS: f32 = 12.;

impl Measure {
    fn of(options: Options) -> Self {
        match options.style {
            Style::Random => Self::Length,
            Style::Words => Self::Words,
        }
    }

    fn label(self) -> &'static str {
        match self {
            Self::Length => "Length",
            Self::Words => "Words",
        }
    }

    fn bounds(self) -> (u8, u8, u8) {
        match self {
            Self::Length => (*LENGTHS.start(), *LENGTHS.end(), 1),
            Self::Words => (*WORD_COUNTS.start(), *WORD_COUNTS.end(), WORD_STEP),
        }
    }

    fn get(self, options: Options) -> u8 {
        match self {
            Self::Length => options.length,
            Self::Words => options.words,
        }
    }

    fn position(self, x: f32, width: f32) -> usize {
        let fraction = ((x - THUMB_RADIUS) / (width - 2. * THUMB_RADIUS).max(1.)).clamp(0., 1.);
        let stops = u8::try_from(self.stops() - 1).unwrap_or_default();
        #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
        let index = (fraction * f32::from(stops)).round() as usize;
        index
    }

    fn stops(self) -> usize {
        let (min, max, step) = self.bounds();
        usize::from((max - min) / step) + 1
    }

    fn index(self, options: Options) -> usize {
        let (min, _, step) = self.bounds();
        usize::from(self.get(options).saturating_sub(min) / step).min(self.stops() - 1)
    }

    fn at(self, index: usize) -> u8 {
        let (min, max, step) = self.bounds();
        u8::try_from(index)
            .ok()
            .and_then(|index| index.checked_mul(step))
            .and_then(|offset| min.checked_add(offset))
            .map_or(max, |value| value.min(max))
    }

    fn with(self, mut options: Options, index: usize) -> Options {
        let value = self.at(index.min(self.stops() - 1));
        match self {
            Self::Length => options.length = value,
            Self::Words => options.words = value,
        }
        options
    }

    fn nudge(self, options: Options, up: bool) -> Options {
        let index = self.index(options);
        let index = if up {
            index + 1
        } else {
            index.saturating_sub(1)
        };
        self.with(options, index)
    }
}

/// Entropy of the generator itself, not of one sample. Matches the core's strength bands.
fn bits(options: Options) -> u32 {
    let bits = options.estimated_bits();
    // Lengths and word counts are bounded, so the estimate always fits.
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    let bits = bits.floor() as u32;
    bits
}

pub(super) fn strength_label(strength: Strength) -> &'static str {
    match strength {
        Strength::Weak => "Weak",
        Strength::Good => "Good",
        Strength::Strong => "Strong",
    }
}

fn noun(style: Style) -> &'static str {
    match style {
        Style::Random => "password",
        Style::Words => "passphrase",
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Glyph {
    Letter,
    Figure,
}

fn glyph(c: char) -> Glyph {
    if c.is_alphabetic() {
        Glyph::Letter
    } else {
        Glyph::Figure
    }
}

impl Mobile {
    /// Run once per frame. The settings preview exists only while its pane is open.
    pub(super) fn sync_generator(&mut self) {
        let options = self.generator;
        if !matches!(self.page, Page::Settings(access::Pane::Generator))
            && !matches!(&self.page, Page::Item(p) if p.generator_preview().is_some())
        {
            self.slider = None;
        }
        match &mut self.page {
            Page::Settings(access::Pane::Generator) => {
                Preview::follow(&mut self.generated, options);
            }
            Page::Item(page) => {
                self.generated = None;
                page.follow_generator(options);
            }
            _ => self.generated = None,
        }
    }

    fn generator_preview(&self, target: Target) -> Option<&Preview> {
        match (target, &self.page) {
            (Target::Settings, _) => self.generated.as_ref(),
            (Target::Field, Page::Item(page)) => page.generator_preview(),
            (Target::Field, _) => None,
        }
    }

    pub(super) fn generated_password(&self, target: Target) -> Option<Zeroizing<String>> {
        self.generator_preview(target)
            .filter(|preview| preview.options == self.generator)
            .and_then(Preview::password)
            .map(|password| Zeroizing::new(password.to_owned()))
    }

    fn regenerate(&mut self, target: Target) {
        let preview = Some(Preview::new(self.generator));
        match (target, &mut self.page) {
            (Target::Settings, _) => self.generated = preview,
            (Target::Field, Page::Item(page)) => page.replace_generator(preview),
            (Target::Field, _) => {}
        }
    }

    fn set_generator(&mut self, options: Options) {
        if options != self.generator && options.is_valid() {
            self.generator = options;
            self.save_settings();
        }
    }

    pub(super) fn copy_generated(&mut self, target: Target) {
        let Some(password) = self.generated_password(target) else {
            return;
        };
        if self.copy(&password, None) {
            let preview = match (target, &mut self.page) {
                (Target::Settings, _) => self.generated.as_mut(),
                (Target::Field, Page::Item(page)) => page.generator_preview_mut(),
                _ => None,
            };
            if let Some(preview) = preview {
                preview.copied = Some(Instant::now());
            }
        }
    }

    fn generator_sample(&self, preview: Option<&Preview>) -> AnyElement {
        let sample = div()
            .flex()
            .flex_wrap()
            .content_start()
            .min_h(px(84.))
            .text_xl()
            .line_height(px(30.));
        let Some(password) = preview.and_then(Preview::password) else {
            return sample
                .items_center()
                .text_base()
                .text_color(self.colors.muted)
                .say("Could not generate. Try again.")
                .into_any_element();
        };
        // The words or characters are separate elements. Read them as one value.
        let sample = sample
            .id("generated")
            .role(Role::Label)
            .aria_label(format!("Generated {}", noun(self.generator.style)))
            .aria_value(password.to_owned());
        if preview.is_some_and(|p| p.options.style == Style::Words) {
            return sample
                .gap_x_2()
                .children(
                    password
                        .split(' ')
                        .map(|word| div().child(SharedString::from(word.to_owned()))),
                )
                .into_any_element();
        }
        // Tint digits and symbols so that 0 and O or 1 and l never read alike.
        sample
            .font_family("IBM Plex Mono")
            .children(password.chars().map(|c| {
                div()
                    .when(glyph(c) == Glyph::Figure, |d| {
                        d.text_color(self.colors.muted)
                            .font_weight(FontWeight::SEMIBOLD)
                    })
                    .child(SharedString::from(c.to_string()))
            }))
            .into_any_element()
    }

    fn strength_row(&self, target: Target, cx: &mut Context<Self>) -> Div {
        let strength = self.generator.strength();
        let mut meter = div().flex().gap_1().flex_none();
        for level in 0..3 {
            meter = meter.child(div().w(px(18.)).h(px(4.)).rounded_full().bg(
                if level < strength.level() {
                    self.colors.fg
                } else {
                    self.colors.line
                },
            ));
        }
        let summary = format!(
            "{}, {} bits",
            strength_label(strength),
            bits(self.generator)
        );
        div()
            .flex()
            .items_center()
            .gap_3()
            .child(meter)
            .child(
                div()
                    .flex_1()
                    .text_sm()
                    .text_color(self.colors.muted)
                    .say(summary),
            )
            .child(self.icon_button(
                "generate-another",
                format!("Generate another {}", noun(self.generator.style)),
                controls::SYNC,
                move |this, _, _| this.regenerate(target),
                cx,
            ))
    }

    fn track_input(measure: Measure, cx: &Context<Self>) -> impl IntoElement + use<> {
        let view = cx.weak_entity();
        gpui::canvas(
            |bounds, window, _| window.insert_hitbox(bounds, gpui::HitboxBehavior::Normal),
            move |bounds, hit, window, _| {
                let input = move |phase: gpui::TouchPhase,
                                  position: Point<gpui::Pixels>,
                                  window: &mut Window,
                                  cx: &mut App| {
                    use gpui::TouchPhase;
                    if phase == TouchPhase::Started
                        && (!bounds.contains(&position) || !hit.is_hovered_at(position, window))
                    {
                        return;
                    }
                    let _ = view.update(cx, |this, cx| {
                        if this.epoch != EPOCH.load(Ordering::Acquire) || this.busy {
                            this.slider = None;
                            return;
                        }
                        let index = measure.position(
                            f32::from(position.x - bounds.left()),
                            f32::from(bounds.size.width),
                        );
                        match phase {
                            TouchPhase::Started => {
                                this.slider = Some((measure, index));
                                window.prevent_default();
                                cx.stop_propagation();
                            }
                            TouchPhase::Moved if this.slider.is_some() => {
                                if this.slider == Some((measure, index)) {
                                    return;
                                }
                                this.slider = Some((measure, index));
                            }
                            TouchPhase::Ended if this.slider.is_some() => {
                                this.slider = None;
                                this.set_generator(measure.with(this.generator, index));
                            }
                            TouchPhase::Cancelled => this.slider = None,
                            _ => return,
                        }
                        this.last_input = Instant::now();
                        cx.notify();
                    });
                };
                let input = std::rc::Rc::new(input);
                let touch = input.clone();
                window.on_mouse_event(move |e: &gpui::TouchDragEvent, phase, window, cx| {
                    if phase.bubble() {
                        touch(e.phase, e.position, window, cx);
                    }
                });
                let down = input.clone();
                window.on_mouse_event(move |e: &gpui::MouseDownEvent, phase, window, cx| {
                    if phase.bubble() && e.button == MouseButton::Left {
                        down(gpui::TouchPhase::Started, e.position, window, cx);
                    }
                });
                let dragged = input.clone();
                window.on_mouse_event(move |e: &gpui::MouseMoveEvent, phase, window, cx| {
                    if phase.bubble() && e.pressed_button == Some(MouseButton::Left) {
                        dragged(gpui::TouchPhase::Moved, e.position, window, cx);
                    }
                });
                window.on_mouse_event(move |e: &gpui::MouseUpEvent, phase, window, cx| {
                    if phase.capture() && e.button == MouseButton::Left {
                        input(gpui::TouchPhase::Ended, e.position, window, cx);
                    }
                });
            },
        )
        .absolute()
        .inset_0()
        .size_full()
    }

    fn slider_value(&self, measure: Measure) -> usize {
        self.slider
            .filter(|(m, _)| *m == measure)
            .map_or_else(|| measure.index(self.generator), |(_, index)| index)
    }

    fn generator_track(&self, measure: Measure, cx: &mut Context<Self>) -> Stateful<Div> {
        let (min, max, step) = measure.bounds();
        let index = self.slider_value(measure);
        let value = measure.at(index);
        let fraction = f32::from(value - min) / f32::from(max - min);
        let rail = |width: gpui::Relative, color: Hsla| {
            div()
                .absolute()
                .left_0()
                .top(px(22.))
                .h(px(4.))
                .w(width)
                .rounded_full()
                .bg(color)
        };
        div()
            .id(("generator-track", measure as usize))
            .role(Role::Slider)
            .aria_label(format!("{}, {value}", measure.label()))
            .aria_numeric_value(f64::from(value))
            .aria_min_numeric_value(f64::from(min))
            .aria_max_numeric_value(f64::from(max))
            .aria_numeric_value_step(f64::from(step))
            .relative()
            .w_full()
            .h(px(48.))
            .flex_none()
            .child(
                div()
                    .absolute()
                    .top_0()
                    .bottom_0()
                    .left(px(THUMB_RADIUS))
                    .right(px(THUMB_RADIUS))
                    .child(rail(gpui::relative(1.), self.colors.line))
                    .child(rail(gpui::relative(fraction), self.colors.fg))
                    .child(
                        div()
                            .absolute()
                            .top(px(24. - THUMB_RADIUS))
                            .left(gpui::relative(fraction))
                            .ml(px(-THUMB_RADIUS))
                            .size(px(2. * THUMB_RADIUS))
                            .rounded_full()
                            .border_2()
                            .border_color(self.colors.panel)
                            .bg(self.colors.fg),
                    ),
            )
            .child(Self::track_input(measure, cx))
    }

    fn generator_size(&self, cx: &mut Context<Self>) -> Div {
        let measure = Measure::of(self.generator);
        let value = measure.at(self.slider_value(measure));
        let (min, max, _) = measure.bounds();
        let nudge = |up: bool, cx: &mut Context<Self>| {
            let limit = if up { value >= max } else { value <= min };
            self.icon_button(
                ("generator-nudge", usize::from(up)),
                match (measure, up) {
                    (Measure::Length, false) => "Shorter",
                    (Measure::Length, true) => "Longer",
                    (Measure::Words, false) => "Fewer words",
                    (Measure::Words, true) => "More words",
                },
                if up { controls::PLUS } else { controls::MINUS },
                move |this, _, _| this.set_generator(measure.nudge(this.generator, up)),
                cx,
            )
            .aria_disabled(limit)
            .when(limit, |b| b.opacity(0.35))
        };
        div()
            .flex()
            .flex_col()
            .rounded_xl()
            .bg(self.colors.panel)
            .px_2()
            .pb_1()
            .child(
                div()
                    .pl_2()
                    .flex()
                    .items_center()
                    .min_h(px(52.))
                    .child(div().flex_1().child(measure.label()))
                    .child(nudge(false, cx))
                    .child(
                        div()
                            .w(px(32.))
                            .text_center()
                            .font_weight(FontWeight::SEMIBOLD)
                            .child(value.to_string()),
                    )
                    .child(nudge(true, cx)),
            )
            .child(self.generator_track(measure, cx))
    }

    fn generator_actions(&self, target: Target, ready: bool, cx: &mut Context<Self>) -> Div {
        let copied = self
            .generator_preview(target)
            .and_then(|p| p.copied)
            .is_some_and(|t| t.elapsed() < Duration::from_secs(2));
        let noun = noun(self.generator.style);
        let copy = self
            .button(
                ("copy-generated", target as usize),
                if copied {
                    "Copied".to_owned()
                } else if target == Target::Settings {
                    format!("Copy {noun}")
                } else {
                    "Copy".to_owned()
                },
                move |this, _, _| this.copy_generated(target),
                cx,
            )
            .flex_row_reverse()
            .gap_2()
            .rounded_xl()
            .min_h(px(52.))
            .child(
                svg()
                    .data(if copied {
                        controls::CHECK
                    } else {
                        controls::COPY
                    })
                    .size(px(19.))
                    .text_color(if target == Target::Settings {
                        self.colors.bg
                    } else {
                        self.colors.fg
                    }),
            );
        let row = div().flex().gap_2().when(!ready, |row| row.opacity(0.4));
        match target {
            Target::Settings => row.child(
                copy.flex_1()
                    .bg(self.colors.fg)
                    .text_color(self.colors.bg)
                    .aria_disabled(!ready),
            ),
            Target::Field => row.child(copy.px_4().aria_disabled(!ready)).child(
                self.primary(
                    "use-generated",
                    if self.replacing_password(cx) {
                        format!("Replace {noun}")
                    } else {
                        format!("Use {noun}")
                    },
                    Self::use_generated,
                    cx,
                )
                .flex_1()
                .rounded_xl()
                .min_h(px(52.))
                .aria_disabled(!ready),
            ),
        }
    }

    /// The editor sheet and the settings pane share this panel. Options are
    /// remembered; the generated value never is.
    pub(super) fn generator_panel(&self, target: Target, cx: &mut Context<Self>) -> Div {
        let preview = self
            .generator_preview(target)
            .filter(|preview| preview.options == self.generator);
        let ready = preview.and_then(Preview::password).is_some();
        let style = self.segments(
            "generator-style",
            ["Password", "Passphrase"],
            usize::from(self.generator.style == Style::Words),
            |this, index, _, _| {
                let mut options = this.generator;
                options.style = [Style::Random, Style::Words][index];
                this.set_generator(options);
            },
            cx,
        );
        let text = div()
            .relative()
            .pr_3()
            .child(self.generator_sample(preview))
            .when(ready, |d| {
                d.child(Self::hold_action(
                    target == Target::Field,
                    move |this, _| this.copy_generated(target),
                    cx,
                ))
            });
        let sample = div()
            .flex()
            .flex_col()
            .gap_2()
            .rounded_xl()
            .bg(self.colors.panel)
            .pl_4()
            .pr_1();
        let strength = self.strength_row(target, cx);
        let mut controls = div()
            .flex()
            .flex_col()
            .gap_3()
            .child(self.generator_size(cx));
        if self.generator.style == Style::Random {
            let options = self.generator;
            let flip = |title, icon, enabled, update: fn(&mut Options), cx: &mut Context<Self>| {
                self.toggle(
                    title,
                    "",
                    icon,
                    enabled,
                    move |this| update(&mut this.generator),
                    cx,
                )
            };
            controls = controls.child(self.group(
                [
                    flip(
                        "Digits",
                        controls::DIGITS,
                        options.digits,
                        |o| o.digits = !o.digits,
                        cx,
                    ),
                    flip(
                        "Symbols",
                        controls::SYMBOLS,
                        options.symbols,
                        |o| o.symbols = !o.symbols,
                        cx,
                    ),
                ],
                cx,
            ));
        }
        // Keep the slider and regenerate button on the fixed side of the
        // wrapping preview. Settings grows down, the editor sheet grows up.
        let panel = div().flex().flex_col().gap_3().child(style);
        let panel = match target {
            Target::Settings => panel
                .child(controls)
                .child(sample.pt_1().pb_4().child(strength).child(text)),
            Target::Field => panel
                .child(sample.pt_4().pb_1().child(text).child(strength))
                .child(controls),
        };
        panel.child(self.generator_actions(target, ready, cx))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn random(length: u8, digits: bool, symbols: bool) -> Options {
        Options {
            style: Style::Random,
            length,
            digits,
            symbols,
            ..Options::default()
        }
    }

    #[test]
    fn previews_follow_options_and_never_outlive_them() {
        let mut slot = None;
        Preview::follow(&mut slot, random(20, true, true));
        let first = slot.as_ref().and_then(Preview::password).map(str::to_owned);
        assert_eq!(first.as_deref().map(str::len), Some(20));
        Preview::follow(&mut slot, random(20, true, true));
        assert_eq!(
            slot.as_ref().and_then(Preview::password).map(str::to_owned),
            first
        );
        Preview::follow(&mut slot, random(32, false, false));
        let next = slot.as_ref().and_then(Preview::password).unwrap_or("");
        assert_eq!(next.len(), 32);
        assert!(next.chars().all(char::is_alphabetic));
    }

    #[test]
    fn invalid_options_never_reach_the_core() {
        let mut words = Options {
            style: Style::Words,
            ..Options::default()
        };
        words.words = 13;
        assert!(Preview::new(words).password().is_none());
        words.words = 15;
        assert_eq!(
            Preview::new(words).password().map(|p| p.split(' ').count()),
            Some(15)
        );
    }

    #[test]
    fn a_drag_clamps_at_both_ends_and_snaps_to_whole_steps() {
        for measure in [Measure::Length, Measure::Words] {
            assert_eq!(measure.position(-8., 200.), 0);
            assert_eq!(measure.position(249., 200.), measure.stops() - 1);
            assert_eq!(measure.position(100., 200.), measure.stops() / 2);
            for x in [0., THUMB_RADIUS * 0.5, THUMB_RADIUS] {
                assert_eq!(measure.position(x, 200.), 0);
                assert_eq!(measure.position(200. - x, 200.), measure.stops() - 1);
            }
        }
    }

    #[test]
    fn every_stop_is_valid_and_round_trips() {
        for measure in [Measure::Length, Measure::Words] {
            let base = Options {
                style: match measure {
                    Measure::Length => Style::Random,
                    Measure::Words => Style::Words,
                },
                ..Options::default()
            };
            for index in 0..measure.stops() {
                let options = measure.with(base, index);
                assert!(options.is_valid(), "{measure:?} {index}");
                assert_eq!(measure.index(options), index);
            }
            let last = measure.with(base, usize::MAX);
            assert_eq!(measure.get(last), measure.bounds().1);
            assert_eq!(measure.nudge(last, true), last);
            let first = measure.with(base, 0);
            assert_eq!(measure.nudge(first, false), first);
        }
        assert_eq!(Measure::Length.stops(), 57);
        assert_eq!(Measure::Words.stops(), 5);
        assert_eq!(Measure::Words.nudge(Options::default(), true).words, 15);
    }

    #[test]
    fn bits_agree_with_the_core_strength_bands() {
        let band = |bits: u32| match bits {
            0..60 => Strength::Weak,
            60..80 => Strength::Good,
            _ => Strength::Strong,
        };
        for length in LENGTHS {
            for (digits, symbols) in [(false, false), (true, false), (false, true), (true, true)] {
                let options = random(length, digits, symbols);
                assert_eq!(band(bits(options)), options.strength(), "{options:?}");
            }
        }
        for words in WORD_COUNTS.step_by(usize::from(WORD_STEP)) {
            let options = Options {
                style: Style::Words,
                words,
                ..Options::default()
            };
            assert_eq!(band(bits(options)), options.strength());
        }
        assert_eq!(bits(random(20, true, true)), 124);
        assert_eq!(
            bits(Options {
                style: Style::Words,
                ..Options::default()
            }),
            128
        );
    }

    #[test]
    fn figures_are_told_apart_from_letters() {
        assert_eq!(glyph('O'), Glyph::Letter);
        assert_eq!(glyph('l'), Glyph::Letter);
        assert_eq!(glyph('0'), Glyph::Figure);
        assert_eq!(glyph('1'), Glyph::Figure);
        assert_eq!(glyph('#'), Glyph::Figure);
    }
}
