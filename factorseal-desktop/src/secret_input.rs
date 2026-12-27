//! Protected input without editor ropes or undo history.
//! Masked by default. Ordinary personal fields can opt into visible text;
//! secret fields never send plaintext to the renderer or text-query callbacks.

use crate::appearance::TypeScale as _;
use crate::controls::text_field;
use factorseal::security::LockedBytes;
use gpui::{
    App, Bounds, Context, ElementInputHandler, EntityInputHandler, EventEmitter, FocusHandle,
    Focusable, KeyDownEvent, MouseButton, Pixels, Point, SharedString, TextRun, UTF16Selection,
    Window, WrappedLine, canvas, div, prelude::*, px, rems,
};
use gpui_component::{ActiveTheme as _, input::InputEvent, tooltip::Tooltip};
use std::ops::{Deref, Range};
use zeroize::Zeroizing;

fn line_x_for_index(line: &gpui::ShapedLine, index: usize) -> Pixels {
    line.x_for_index(index.min(line.len()))
}

fn line_index_for_x(line: &gpui::ShapedLine, x: Pixels) -> usize {
    line.closest_index_for_x(x)
}

fn fitting_index(line: &gpui::ShapedLine, text: &str, width: Pixels) -> usize {
    let mut index = line_index_for_x(line, width).min(text.len());
    while index > 0 && (!text.is_char_boundary(index) || line_x_for_index(line, index) > width) {
        index -= 1;
    }
    index
}

fn rendered_text(value: &str, masked: bool) -> String {
    if masked {
        "•".repeat(value.chars().count())
    } else {
        value.to_owned()
    }
}

fn queried_text(value: &str, masked: bool) -> String {
    if masked {
        "*".repeat(value.encode_utf16().count())
    } else {
        value.to_owned()
    }
}

fn rendered_index(value: &str, index: usize, masked: bool) -> usize {
    if masked {
        value[..index].chars().count() * "•".len()
    } else {
        index
    }
}

fn source_index(value: &str, index: usize, masked: bool) -> usize {
    if masked {
        value
            .char_indices()
            .nth(index / "•".len())
            .map_or(value.len(), |(i, _)| i)
    } else if value.is_char_boundary(index) {
        index
    } else {
        value.len()
    }
}

fn shaped_text(value: &str, masked: bool, wrap: bool) -> String {
    rendered_text(value, masked).replace(|c| c == '\r' || (c == '\n' && !wrap), " ")
}

const LINE_HEIGHT: gpui::Rems = rems(20. / 16.);
const ELLIPSIS: &str = "…";

// GPUI shapes one WrappedLine per paragraph. Its indices exclude the
// newline between paragraphs, but the input buffer counts that byte.
fn wrapped_position(lines: &[WrappedLine], mut index: usize, line_height: Pixels) -> Point<Pixels> {
    let mut origin = Point::default();
    for line in lines {
        if index <= line.len() {
            return origin
                + line
                    .position_for_index(index, line_height)
                    .unwrap_or_default();
        }
        index -= line.len() + 1;
        origin.y += line.size(line_height).height;
    }
    origin
}

fn wrapped_index_for_point(
    lines: &[WrappedLine],
    mut point: Point<Pixels>,
    line_height: Pixels,
) -> usize {
    let mut start = 0usize;
    for line in lines {
        let height = line.size(line_height).height;
        if point.y < height {
            return start
                + line
                    .closest_index_for_position(point, line_height)
                    .unwrap_or_else(|index| index);
        }
        start += line.len() + 1;
        point.y -= height;
    }
    start.saturating_sub(1)
}

fn selection_rects(
    lines: &[WrappedLine],
    selection: Range<usize>,
    line_height: Pixels,
) -> Vec<Bounds<Pixels>> {
    let mut rects = Vec::new();
    let mut start = 0;
    let mut y = px(0.);
    for line in lines {
        if start >= selection.end {
            break;
        }
        let layout = &line.unwrapped_layout;
        let mut row_start = 0;
        let breaks = line
            .wrap_boundaries
            .iter()
            .map(|boundary| layout.runs[boundary.run_ix].glyphs[boundary.glyph_ix].index);
        for row_end in breaks.chain([line.len()]) {
            let from = selection.start.saturating_sub(start).max(row_start);
            let to = selection.end.saturating_sub(start).min(row_end);
            if from < to {
                let x = layout.x_for_index(from);
                let right = layout.x_for_index(to);
                rects.push(Bounds::new(
                    gpui::point(x.min(right) - layout.x_for_index(row_start), y),
                    gpui::size((right - x).abs(), line_height),
                ));
            }
            row_start = row_end;
            y += line_height;
        }
        start += line.len() + 1;
    }
    rects
}

const MAX_BYTES: usize = 64 * 1024;

#[derive(Default)]
struct LockedText(LockedBytes);
impl Deref for LockedText {
    type Target = str;
    fn deref(&self) -> &str {
        std::str::from_utf8(&self.0).expect("secret edits preserve valid UTF-8")
    }
}
#[derive(Default)]
struct SecretBuffer {
    text: LockedText,
    allocation_failed: bool,
    multiline: bool,
}
impl SecretBuffer {
    fn replace(&mut self, range: Range<usize>, text: &str) -> bool {
        self.replace_with(range, text, LockedBytes::zeroed)
    }
    fn replace_with(
        &mut self,
        range: Range<usize>,
        text: &str,
        allocate: impl FnOnce(usize) -> factorseal::VaultResult<LockedBytes>,
    ) -> bool {
        if range.start > range.end
            || range.end > self.text.len()
            || !self.text.is_char_boundary(range.start)
            || !self.text.is_char_boundary(range.end)
            || self.text.len() - range.len() + text.len() > MAX_BYTES
            || (!self.multiline && text.contains(['\n', '\r']))
        {
            return false;
        }
        // Allocate and lock before copying; the superseded mapping wipes on drop.
        let Ok(mut next) = allocate(self.text.len() - range.len() + text.len()) else {
            self.allocation_failed = true;
            return false;
        };
        next[..range.start].copy_from_slice(self.text[..range.start].as_bytes());
        next[range.start..range.start + text.len()].copy_from_slice(text.as_bytes());
        next[range.start + text.len()..].copy_from_slice(self.text[range.end..].as_bytes());
        self.text = LockedText(next);
        self.allocation_failed = false;
        true
    }
    fn byte_offset(&self, offset: usize) -> usize {
        let mut count = 0;
        for (index, ch) in self.text.char_indices() {
            if count >= offset {
                return index;
            }
            count += ch.len_utf16();
        }
        self.text.len()
    }
    fn utf16_offset(&self, offset: usize) -> usize {
        self.text[..offset].encode_utf16().count()
    }
}

#[allow(clippy::struct_excessive_bools)]
pub(crate) struct SecretInputState {
    secret: SecretBuffer,
    masked: bool,
    plain: bool,
    bare: bool,
    read_only: bool,
    submit_on_enter: bool,
    newline_on_enter: bool,
    blur_subscription: Option<gpui::Subscription>,
    focus: FocusHandle,
    placeholder: SharedString,
    selection: Range<usize>,
    marked: Option<Range<usize>>,
    reversed: bool,
    last_layout: Option<(gpui::ShapedLine, Point<Pixels>)>,
    wrap: bool,
    last_wrapped: Option<(Vec<WrappedLine>, Point<Pixels>, Pixels)>,
    truncated: bool,
}
pub(crate) struct CancelEdit;
pub(crate) struct PasteItem(pub(crate) gpui::ClipboardItem);

impl EventEmitter<InputEvent> for SecretInputState {}
impl EventEmitter<CancelEdit> for SecretInputState {}
impl EventEmitter<PasteItem> for SecretInputState {}
impl Focusable for SecretInputState {
    fn focus_handle(&self, _: &App) -> FocusHandle {
        self.focus.clone()
    }
}
impl SecretInputState {
    pub(crate) fn masked(mut self, masked: bool) -> Self {
        self.masked = masked;
        self
    }
    pub(crate) fn is_masked(&self) -> bool {
        self.masked
    }
    pub(crate) fn set_masked(&mut self, masked: bool, cx: &mut Context<Self>) {
        self.masked = masked;
        self.last_layout = None;
        self.last_wrapped = None;
        self.truncated = false;
        self.marked = None;
        cx.notify();
    }
    /// Allow multiline values in the same bounded, locked storage.
    pub(crate) fn multiline(mut self) -> Self {
        self.secret.multiline = true;
        self
    }
    pub(crate) fn wrapped(mut self) -> Self {
        self.wrap = true;
        self
    }
    pub(crate) fn single_line(mut self) -> Self {
        self.wrap = false;
        self
    }
    pub(crate) fn newline_on_enter(mut self) -> Self {
        self.newline_on_enter = true;
        self
    }
    pub(crate) fn new(_window: &mut Window, cx: &mut Context<Self>) -> Self {
        Self::empty(cx)
    }
    fn empty(cx: &mut Context<Self>) -> Self {
        Self {
            secret: SecretBuffer::default(),
            masked: true,
            plain: false,
            bare: false,
            read_only: false,
            submit_on_enter: false,
            newline_on_enter: false,
            blur_subscription: None,
            focus: cx.focus_handle().tab_stop(true),
            placeholder: "".into(),
            selection: 0..0,
            marked: None,
            reversed: false,
            last_layout: None,
            wrap: false,
            last_wrapped: None,
            truncated: false,
        }
    }
    pub(crate) fn from_value(value: &str, masked: bool, cx: &mut Context<Self>) -> Self {
        let mut input = Self::empty(cx).multiline().masked(masked);
        input.submit_on_enter = true;
        if !input.secret.replace(0..0, value) {
            input.secret.allocation_failed = true;
        }
        input.selection = input.secret.text.len()..input.secret.text.len();
        input
    }
    pub(crate) fn read_only(cx: &mut Context<Self>) -> Self {
        let mut input = Self::empty(cx).multiline().wrapped().plain();
        input.read_only = true;
        input
    }
    pub(crate) fn plain(mut self) -> Self {
        self.plain = true;
        self
    }
    pub(crate) fn bare(mut self) -> Self {
        self.bare = true;
        self
    }
    pub(crate) fn set_placeholder(&mut self, value: &'static str, cx: &mut Context<Self>) {
        self.placeholder = value.into();
        cx.notify();
    }
    pub(crate) fn placeholder(mut self, value: &'static str) -> Self {
        self.placeholder = value.into();
        self
    }
    pub(crate) fn value(&self) -> Zeroizing<String> {
        Zeroizing::new(if self.secret.allocation_failed {
            String::new()
        } else {
            self.secret.text.to_string()
        })
    }
    pub(crate) fn allocation_failed(&self) -> bool {
        self.secret.allocation_failed
    }
    pub(crate) fn clear(&mut self, cx: &mut Context<Self>) {
        self.secret = SecretBuffer {
            multiline: self.secret.multiline,
            ..SecretBuffer::default()
        };
        self.selection = 0..0;
        self.reversed = false;
        self.last_layout = None;
        self.last_wrapped = None;
        self.truncated = false;
        self.marked = None;
        cx.notify();
    }
    pub(crate) fn set_value(&mut self, value: &str, _: &mut Window, cx: &mut Context<Self>) {
        self.replace(value, cx);
    }
    pub(crate) fn replace(&mut self, value: &str, cx: &mut Context<Self>) {
        self.clear(cx);
        self.secret.replace(0..0, value);
        let end = self.secret.text.len();
        self.selection = end..end;
        self.reversed = false;
    }
    pub(crate) fn focus(&self, window: &mut Window, cx: &mut Context<Self>) {
        window.focus(&self.focus, cx);
    }
    pub(crate) fn select_all(&mut self, cx: &mut Context<Self>) {
        self.selection = 0..self.secret.text.len();
        self.reversed = false;
        cx.notify();
    }
    fn range_byte_offset(&self, range: Range<usize>) -> Range<usize> {
        self.secret.byte_offset(range.start)..self.secret.byte_offset(range.end)
    }
    fn wraps(&self) -> bool {
        self.wrap && (self.read_only || !self.masked)
    }
    fn rendered_selection(&self) -> Range<usize> {
        let display = |index| rendered_index(&self.secret.text, index, self.masked);
        display(self.selection.start)..display(self.selection.end)
    }
    fn byte_index_for_point(&self, point: Point<Pixels>) -> usize {
        let index = if self.wraps()
            && let Some((lines, origin, line_height)) = &self.last_wrapped
        {
            wrapped_index_for_point(lines, point - *origin, *line_height)
        } else if let Some((line, origin)) = &self.last_layout {
            line_index_for_x(line, point.x - origin.x)
        } else {
            return self.secret.text.len();
        };
        source_index(&self.secret.text, index, self.masked)
    }
    fn key_down(&mut self, event: &KeyDownEvent, window: &mut Window, cx: &mut Context<Self>) {
        let key = event.keystroke.key.as_str();
        let modifiers = event.keystroke.modifiers;
        let command = if cfg!(target_os = "macos") {
            modifiers.platform
        } else {
            modifiers.control
        };
        match key {
            "escape" if self.submit_on_enter => {
                cx.emit(CancelEdit);
                window.blur(cx);
            }
            "escape" => self.clear(cx),
            "enter"
                if self.secret.multiline
                    && (!self.submit_on_enter || self.newline_on_enter || modifiers.shift) =>
            {
                let range = self.selection.clone();
                if self.secret.replace(range.clone(), "\n") {
                    self.selection = range.start + 1..range.start + 1;
                    cx.emit(InputEvent::Change);
                    cx.notify();
                }
            }
            "enter" => cx.emit(InputEvent::PressEnter {
                secondary: false,
                shift: modifiers.shift,
            }),
            "a" if command => self.select_all(cx),
            "v" if command => {
                if let Some(item) = cx.read_from_clipboard() {
                    match item.text() {
                        Some(text) => {
                            let text = Zeroizing::new(text);
                            self.replace_text_in_range(None, &text, window, cx);
                        }
                        None => cx.emit(PasteItem(item)),
                    }
                }
            }
            // Secret inputs deliberately have no copy/cut or undo/redo export path.
            "c" | "x" | "z" | "y" if command => {}
            "backspace" | "delete" => {
                if self.selection.is_empty() {
                    if key == "backspace" {
                        self.selection.start = self.secret.text[..self.selection.start]
                            .char_indices()
                            .next_back()
                            .map_or(0, |(i, _)| i);
                    } else if let Some(ch) = self.secret.text[self.selection.end..].chars().next() {
                        self.selection.end += ch.len_utf8();
                    }
                }
                self.replace_text_in_range(None, "", window, cx);
            }
            "left" | "right" | "home" | "end" => {
                let end = if self.reversed {
                    self.selection.start
                } else {
                    self.selection.end
                };
                let anchor = if self.reversed {
                    self.selection.end
                } else {
                    self.selection.start
                };
                let next = match key {
                    "home" => 0,
                    "end" => self.secret.text.len(),
                    "left" if !modifiers.shift && !self.selection.is_empty() => {
                        self.selection.start
                    }
                    "right" if !modifiers.shift && !self.selection.is_empty() => self.selection.end,
                    "left" => self.secret.text[..end]
                        .char_indices()
                        .next_back()
                        .map_or(0, |(i, _)| i),
                    _ => {
                        end + self.secret.text[end..]
                            .chars()
                            .next()
                            .map_or(0, char::len_utf8)
                    }
                };
                self.selection = if modifiers.shift {
                    anchor.min(next)..anchor.max(next)
                } else {
                    next..next
                };
                self.reversed = modifiers.shift && next < anchor;
                self.marked = None;
                cx.notify();
            }
            _ => return,
        }
        cx.stop_propagation();
    }
}

impl EntityInputHandler for SecretInputState {
    fn text_for_range(
        &mut self,
        range: Range<usize>,
        actual: &mut Option<Range<usize>>,
        _: &mut Window,
        _: &mut Context<Self>,
    ) -> Option<String> {
        let range = self.range_byte_offset(range);
        *actual = Some(self.secret.utf16_offset(range.start)..self.secret.utf16_offset(range.end));
        Some(queried_text(&self.secret.text[range], self.masked))
    }
    fn selected_text_range(
        &mut self,
        _: bool,
        _: &mut Window,
        _: &mut Context<Self>,
    ) -> Option<UTF16Selection> {
        Some(UTF16Selection {
            range: self.secret.utf16_offset(self.selection.start)
                ..self.secret.utf16_offset(self.selection.end),
            reversed: self.reversed,
        })
    }
    fn marked_text_range(&self, _: &mut Window, _: &mut Context<Self>) -> Option<Range<usize>> {
        self.marked
            .as_ref()
            .map(|r| self.secret.utf16_offset(r.start)..self.secret.utf16_offset(r.end))
    }
    fn unmark_text(&mut self, _: &mut Window, _: &mut Context<Self>) {
        self.marked = None;
    }
    fn replace_text_in_range(
        &mut self,
        range: Option<Range<usize>>,
        text: &str,
        _: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let range = range
            .map(|r| self.range_byte_offset(r))
            .or_else(|| self.marked.clone())
            .unwrap_or_else(|| self.selection.clone());
        let end = range.start + text.len();
        if self.secret.replace(range, text) {
            self.selection = end..end;
            self.reversed = false;
            self.marked = None;
            cx.emit(InputEvent::Change);
        }
        cx.notify();
    }
    fn replace_and_mark_text_in_range(
        &mut self,
        range: Option<Range<usize>>,
        text: &str,
        selected: Option<Range<usize>>,
        _window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let range = range
            .map(|r| self.range_byte_offset(r))
            .or_else(|| self.marked.clone())
            .unwrap_or_else(|| self.selection.clone());
        let start = range.start;
        let utf16_start = self.secret.utf16_offset(start);
        if !self.secret.replace(range, text) {
            cx.notify();
            return;
        }
        self.selection = start + text.len()..start + text.len();
        self.reversed = false;
        self.marked = (!text.is_empty()).then_some(start..start + text.len());
        if let Some(selected) = selected {
            self.selection =
                self.range_byte_offset(utf16_start + selected.start..utf16_start + selected.end);
        }
        cx.emit(InputEvent::Change);
        cx.notify();
    }
    fn bounds_for_range(
        &mut self,
        _: Range<usize>,
        bounds: Bounds<Pixels>,
        _: &mut Window,
        _: &mut Context<Self>,
    ) -> Option<Bounds<Pixels>> {
        Some(bounds)
    }
    fn character_index_for_point(
        &mut self,
        point: Point<Pixels>,
        _: &mut Window,
        _: &mut Context<Self>,
    ) -> Option<usize> {
        Some(self.secret.utf16_offset(self.byte_index_for_point(point)))
    }
}

impl Render for SecretInputState {
    #[allow(clippy::too_many_lines)]
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        if self.submit_on_enter && self.blur_subscription.is_none() {
            self.blur_subscription = Some(cx.on_blur(&self.focus, window, |_, _, cx| {
                cx.emit(InputEvent::Blur);
            }));
        }
        let entity = cx.entity();
        let line_height = LINE_HEIGHT.to_pixels(window.rem_size());
        let text: SharedString = if self.secret.text.is_empty() {
            self.placeholder.clone()
        } else {
            shaped_text(&self.secret.text, self.masked, self.wraps()).into()
        };
        let color = if self.secret.text.is_empty() {
            cx.theme().muted_foreground
        } else {
            cx.theme().foreground
        };
        let input = div()
            .w_full()
            .text_body()
            .rounded_md()
            .when(!self.bare, |this| {
                this.bg(crate::theming::input_background(cx))
            })
            .when(!self.read_only && !self.bare, |this| {
                text_field(this, self.focus.is_focused(window), window, cx)
            })
            .when(!self.read_only && self.bare, gpui::Styled::cursor_text)
            .when(self.plain && !self.focus.is_focused(window), |input| {
                input
                    .border_color(gpui::transparent_black())
                    .bg(gpui::transparent_black())
            })
            .when(!self.read_only, |input| {
                input
                    .track_focus(&self.focus)
                    .key_context("FactorsealSecret")
                    .on_key_down(cx.listener(Self::key_down))
                    .on_mouse_down(
                        MouseButton::Left,
                        cx.listener(|this, event: &gpui::MouseDownEvent, window, cx| {
                            this.focus(window, cx);
                            let end = this.byte_index_for_point(event.position);
                            this.selection = end..end;
                            this.reversed = false;
                            cx.notify();
                        }),
                    )
            });
        let truncate = self.read_only;
        let input = if self.wraps() {
            input.min_h_8().child(
                div()
                    .w_full()
                    .px_3()
                    .py(rems(6. / 16.))
                    .overflow_hidden()
                    .child(Self::wrapped_canvas(text, color, line_height, entity)),
            )
        } else {
            input.h_8().child(
                div().size_full().px_3().py_1().overflow_hidden().child(
                    canvas(
                        move |bounds, window, _| {
                            let style = window.text_style();
                            let font_size = style.font_size.to_pixels(window.rem_size());
                            let run = |len| TextRun {
                                len,
                                font: style.font(),
                                color,
                                background_color: None,
                                underline: None,
                                strikethrough: None,
                            };
                            let shape = |text: SharedString| {
                                let runs = [run(text.len())];
                                window
                                    .text_system()
                                    .shape_line(text, font_size, &runs, None)
                            };
                            let line = shape(text.clone());
                            if !truncate || line.width <= bounds.size.width {
                                return (line, false);
                            }
                            let room = bounds.size.width - shape(ELLIPSIS.into()).width;
                            let kept = &text[..fitting_index(&line, &text, room)];
                            (shape(format!("{}{ELLIPSIS}", kept.trim_end()).into()), true)
                        },
                        move |bounds, (line, truncated), window, cx| {
                            let input = entity.read(cx);
                            let focus = input.focus.clone();
                            let selection = input.rendered_selection();
                            let caret = line_x_for_index(
                                &line,
                                if input.reversed {
                                    selection.start
                                } else {
                                    selection.end
                                },
                            );
                            let offset = if focus.is_focused(window) {
                                (caret - bounds.size.width + px(2.)).max(px(0.))
                            } else {
                                px(0.)
                            };
                            let origin = bounds.origin - gpui::point(offset, px(0.));
                            if focus.is_focused(window) {
                                if selection.is_empty() {
                                    window.paint_quad(gpui::fill(
                                        Bounds::new(
                                            origin + gpui::point(caret, px(0.)),
                                            gpui::size(px(1.), bounds.size.height),
                                        ),
                                        cx.theme().foreground,
                                    ));
                                } else {
                                    let start = line_x_for_index(&line, selection.start);
                                    let end = line_x_for_index(&line, selection.end);
                                    window.paint_quad(gpui::fill(
                                        Bounds::new(
                                            origin + gpui::point(start.min(end), px(0.)),
                                            gpui::size((end - start).abs(), bounds.size.height),
                                        ),
                                        cx.theme().selection,
                                    ));
                                }
                            }
                            window.handle_input(
                                &focus,
                                ElementInputHandler::new(bounds, entity.clone()),
                                cx,
                            );
                            let _ = line.paint(
                                origin,
                                bounds.size.height,
                                gpui::TextAlign::Left,
                                None,
                                window,
                                cx,
                            );
                            entity.update(cx, |input, _| {
                                input.last_layout = Some((line, origin));
                                input.truncated = truncated;
                            });
                        },
                    )
                    .w_full()
                    .h_full(),
                ),
            )
        };
        let tooltip = (self.truncated && !self.masked)
            .then(|| SharedString::from(self.secret.text.to_string()));
        div()
            .id("secret-input")
            .w_full()
            .child(input)
            .when_some(tooltip, |this, tooltip| {
                this.tooltip(move |window, cx| Tooltip::new(tooltip.clone()).build(window, cx))
            })
            .when(self.secret.allocation_failed, |this| {
                this.child(div().text_caption().child("Unable to secure input memory"))
            })
    }
}

impl SecretInputState {
    fn wrapped_canvas(
        text: SharedString,
        color: gpui::Hsla,
        line_height: Pixels,
        entity: gpui::Entity<Self>,
    ) -> impl IntoElement {
        let sizer = div().w_full().opacity(0.).child(text.clone());
        let canvas = canvas(
            move |bounds, window, _| {
                let style = window.text_style();
                let run = TextRun {
                    len: text.len(),
                    font: style.font(),
                    color,
                    background_color: None,
                    underline: None,
                    strikethrough: None,
                };
                let lines = window
                    .text_system()
                    .shape_text(
                        text,
                        style.font_size.to_pixels(window.rem_size()),
                        &[run],
                        Some(bounds.size.width),
                        None,
                    )
                    .ok()?;
                Some(lines.into_vec())
            },
            move |bounds, lines, window, cx| {
                let Some(lines) = lines else {
                    return;
                };
                let input = entity.read(cx);
                let focus = input.focus.clone();
                if focus.is_focused(window) {
                    let selection = input.rendered_selection();
                    if selection.is_empty() {
                        let caret = wrapped_position(&lines, selection.end, line_height);
                        window.paint_quad(gpui::fill(
                            Bounds::new(bounds.origin + caret, gpui::size(px(1.), line_height)),
                            cx.theme().foreground,
                        ));
                    } else {
                        for selected_bounds in selection_rects(&lines, selection, line_height) {
                            window.paint_quad(gpui::fill(
                                selected_bounds + bounds.origin,
                                cx.theme().selection,
                            ));
                        }
                    }
                }
                window.handle_input(&focus, ElementInputHandler::new(bounds, entity.clone()), cx);
                let mut origin = bounds.origin;
                for line in &lines {
                    let _ = line.paint(
                        origin,
                        line_height,
                        gpui::TextAlign::Left,
                        Some(bounds),
                        window,
                        cx,
                    );
                    origin.y += line.size(line_height).height;
                }
                entity.update(cx, |input, _| {
                    input.last_wrapped = Some((lines, bounds.origin, line_height));
                });
            },
        )
        .absolute()
        .inset_0();
        div()
            .relative()
            .w_full()
            .line_height(line_height)
            .child(sizer)
            .child(canvas)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn text_system() -> std::sync::Arc<gpui::TextSystem> {
        // The macOS benchmark helper creates an AppKit platform, which requires
        // the main thread. The text renderer itself can run on a test thread.
        #[cfg(target_os = "macos")]
        let renderer = std::sync::Arc::new(gpui_platform_apple::AppleTextSystem::new());
        #[cfg(not(target_os = "macos"))]
        let renderer = gpui_platform::bench_text_system();
        let system = std::sync::Arc::new(gpui::TextSystem::new(renderer));
        system
            .add_fonts(vec![std::borrow::Cow::Borrowed(include_bytes!(
                "../../assets/fonts/ibm-plex-sans/IBMPlexSans-Regular.ttf"
            ))])
            .unwrap();
        system
    }

    #[test]
    fn wrapped_carets_round_trip_across_unicode_and_hard_breaks() {
        let system = gpui::WindowTextSystem::new(text_system());
        let text = "abé🙂\n\nsecond line wraps here\n";
        let lines = system
            .shape_text(
                text.into(),
                px(16.),
                &[TextRun {
                    len: text.len(),
                    ..Default::default()
                }],
                Some(px(64.)),
                None,
            )
            .unwrap();
        assert!(lines.iter().any(|line| !line.wrap_boundaries.is_empty()));
        let selected = selection_rects(&lines, 2..text.len(), px(20.));
        assert_eq!(selected[0].origin.x, wrapped_position(&lines, 2, px(20.)).x);
        assert_eq!(selected[1].origin.y, px(40.));
        assert_eq!(selected.len(), 2 + lines[2].wrap_boundaries.len());
        assert!(selected.iter().all(|rect| rect.size.width > px(0.)));
        for index in text
            .char_indices()
            .map(|(index, _)| index)
            .chain([text.len()])
        {
            let point = wrapped_position(&lines, index, px(20.));
            assert_eq!(wrapped_index_for_point(&lines, point, px(20.)), index);
        }
    }

    #[test]
    fn masked_carets_round_trip_without_shaping_the_secret() {
        let system = gpui::WindowTextSystem::new(text_system());
        let secret = "sëcret🙂";
        let display = shaped_text(secret, true, false);
        let line = system.shape_line(
            display.clone().into(),
            px(16.),
            &[TextRun {
                len: display.len(),
                ..Default::default()
            }],
            None,
        );
        assert_eq!(line.text.as_ref(), "•".repeat(secret.chars().count()));
        for offset in secret.char_indices().map(|(i, _)| i).chain([secret.len()]) {
            let index = rendered_index(secret, offset, true);
            let hit = line_index_for_x(&line, line_x_for_index(&line, index));
            assert_eq!(source_index(secret, hit, true), offset);
        }
    }

    #[test]
    fn visible_and_masked_fields_preserve_unicode_positions_without_leaking_secrets() {
        let value = "aé🔑";
        assert_eq!(rendered_text(value, false), value);
        assert_eq!(queried_text(value, false), value);
        assert_eq!(rendered_index(value, 3, false), 3);
        assert_eq!(rendered_text(value, true), "•••");
        assert_eq!(queried_text(value, true), "****");
        assert_eq!(rendered_index(value, 3, true), 6);
    }

    #[test]
    fn only_wrapped_visible_inputs_shape_line_breaks() {
        assert_eq!(shaped_text("a\nb\r\nc", false, false), "a b  c");
        assert_eq!(shaped_text("a\nb\r\nc", false, true), "a\nb \nc");
        assert_eq!(shaped_text("a\nb", true, true), "•••");
    }

    #[test]
    fn multiline_personal_values_use_the_bounded_secret_buffer() {
        let mut secret = SecretBuffer {
            multiline: true,
            ..SecretBuffer::default()
        };
        assert!(secret.replace(0..0, "-----BEGIN KEY-----\nsecret\n-----END KEY-----\n"));
        assert!(secret.text.ends_with("-----END KEY-----\n"));
        assert!(!secret.replace(0..0, &"x".repeat(MAX_BYTES)));
        assert!(secret.replace(0..secret.text.len(), ""));
        assert!(secret.text.is_empty());
    }
    #[test]
    fn failed_lock_keeps_previous_edit_and_reports_failure_until_recovery() {
        let mut secret = SecretBuffer::default();
        assert!(secret.replace(0..0, "original"));
        assert!(!secret.replace_with(0..8, "replacement", |_| Err(
            factorseal::VaultError::Protection("test lock failure".into())
        )));
        assert_eq!(&*secret.text, "original");
        assert!(secret.allocation_failed);
        assert!(secret.replace(0..8, "recovered"));
        assert!(!secret.allocation_failed);
        assert_eq!(&*secret.text, "recovered");
    }
    #[test]
    fn large_password_edits_and_clear_preserve_utf8() {
        let mut secret = SecretBuffer::default();
        let text = "🔐".repeat(MAX_BYTES / 4);
        assert!(secret.replace(0..0, &text));
        assert_eq!(&*secret.text, text);
        assert!(!secret.replace(0..0, "x"));
        assert_eq!(&*secret.text, text);
        assert!(secret.replace(0..MAX_BYTES, ""));
        assert!(secret.text.is_empty());
    }
    #[test]
    fn bounded_utf8_edits_preserve_only_current_text() {
        let mut secret = SecretBuffer::default();
        assert!(secret.replace(0..0, "a🔐b"));
        assert_eq!(secret.byte_offset(3), 5);
        assert_eq!(secret.utf16_offset(5), 3);
        assert!(!secret.replace(2..3, "x"));
        assert!(secret.replace(1..5, "X"));
        assert_eq!(&*secret.text, "aXb");
        assert!(!secret.replace(0..0, &"x".repeat(MAX_BYTES)));
        assert!(!secret.replace(0..0, "\n"));
        assert!(secret.replace(0..3, ""));
        assert!(secret.text.is_empty());
    }
}
