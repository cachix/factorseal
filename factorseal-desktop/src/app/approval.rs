//! Shared layout for keyring and browser consent.
use super::activity::visible_text;
use super::*;

#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) enum Word {
    Text(String),
    #[cfg(any(target_os = "linux", target_family = "wasm"))]
    Program(String),
    Site(String),
    #[cfg(any(target_os = "linux", target_family = "wasm"))]
    Secret(String),
}

pub(super) fn question_text(words: &[Word]) -> String {
    words
        .iter()
        .map(|word| match word {
            Word::Text(text) | Word::Site(text) => text.as_str(),
            #[cfg(any(target_os = "linux", target_family = "wasm"))]
            Word::Program(text) | Word::Secret(text) => text.as_str(),
        })
        .collect::<Vec<_>>()
        .join(" ")
        .replace(" ?", "?")
}

pub(super) fn path_breaks(path: &str) -> String {
    breaks_after(path, '/')
}

// Wrap after separators. Keep hyphenated names together while they fit a line.
fn breaks_after(text: &str, separator: char) -> String {
    text.split(separator)
        .map(|part| {
            if part.chars().count() <= 32 {
                part.replace('-', "-\u{2060}")
            } else {
                part.to_owned()
            }
        })
        .collect::<Vec<_>>()
        .join(&format!("{separator}\u{200B}"))
}

enum FactValue {
    Text(String),
    Path(String),
    #[cfg(any(target_os = "linux", target_family = "wasm"))]
    Chips(Vec<String>),
}

pub(super) struct Fact {
    icon: gpui_component::Icon,
    label: &'static str,
    value: FactValue,
    note: Option<String>,
}

impl Fact {
    pub(super) fn text(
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

    pub(super) fn path(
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

    #[cfg(any(target_os = "linux", target_family = "wasm"))]
    pub(super) fn chips(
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

    #[cfg(any(target_os = "linux", target_family = "wasm"))]
    pub(super) fn note(mut self, note: Option<String>) -> Self {
        self.note = note;
        self
    }
}

enum Piece<'a> {
    Text(&'a str),
    Chip(&'a Word),
}

fn chip(word: &Word, cx: &App) -> Div {
    let theme = cx.theme();
    let (icon, text) = match word {
        Word::Site(text) => (gpui_component::Icon::from(IconName::Globe), text),
        Word::Text(text) => (gpui_component::Icon::from(Glyph::Key), text),
        #[cfg(any(target_os = "linux", target_family = "wasm"))]
        Word::Program(text) => (gpui_component::Icon::from(IconName::SquareTerminal), text),
        #[cfg(any(target_os = "linux", target_family = "wasm"))]
        Word::Secret(text) => (gpui_component::Icon::from(Glyph::Key), text),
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
        .child(if matches!(word, Word::Site(_)) {
            div().min_w_0().child(wrapped(text))
        } else {
            div()
                .min_w_0()
                .overflow_hidden()
                .whitespace_nowrap()
                .text_ellipsis_middle()
                .child(visible_text(text))
        })
}

/// A longer address does not fit inside the question.
pub(super) fn long_site(site: &str) -> bool {
    site.chars().count() > 32
}

// Show the whole address. A port or the end of a long domain can change the
// recipient.
fn address(site: &str, cx: &App) -> Div {
    let theme = cx.theme();
    let line = rems(1.375);
    h_flex()
        .w_full()
        .items_start()
        .gap_2()
        .px_3()
        .py_2()
        .rounded(px(8.))
        .bg(theme.group_box)
        .border_1()
        .border_color(theme.border)
        .line_height(line)
        .child(
            h_flex().h(line).flex_none().child(
                gpui_component::Icon::from(IconName::Globe)
                    .size_4()
                    .text_color(theme.muted_foreground),
            ),
        )
        .child(
            div()
                .flex_1()
                .min_w_0()
                .child(breaks_after(&visible_text(site), '.')),
        )
}

pub(super) fn sentence(words: &[Word], cx: &App) -> gpui::Stateful<Div> {
    let mut long = None;
    let short: Vec<Word> = words
        .iter()
        .map(|word| match word {
            Word::Site(site) if long_site(site) => {
                long = Some(site);
                Word::Text("this site".into())
            }
            word => word.clone(),
        })
        .collect();
    v_flex()
        .id("access-question")
        .role(gpui::Role::Heading)
        .aria_label(question_text(words))
        .gap_3()
        .child(question_line(&short, cx))
        .when_some(long, |question, site| question.child(address(site, cx)))
}

fn question_line(words: &[Word], cx: &App) -> Div {
    let pieces: Vec<Piece> = words
        .iter()
        .flat_map(|word| match word {
            Word::Text(text) => text.split_whitespace().map(Piece::Text).collect(),
            Word::Site(_) => vec![Piece::Chip(word)],
            #[cfg(any(target_os = "linux", target_family = "wasm"))]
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
        .flex_wrap()
        .items_center()
        .gap_x(rems(0.3))
        .gap_y(rems(0.375))
        .text_size(rems(17. / 16.))
        .font_semibold()
        .children(elements)
}

pub(super) fn fact_rows(facts: &[Fact], cx: &App) -> Div {
    let theme = cx.theme();
    v_flex().gap_0p5().children(facts.iter().map(|fact| {
        let value = match &fact.value {
            FactValue::Text(text) => div().child(visible_text(text)),
            FactValue::Path(path) => div()
                .font_family(theme.mono_font_family.clone())
                .text_caption()
                .children(path.lines().map(|line| div().child(path_breaks(line)))),
            #[cfg(any(target_os = "linux", target_family = "wasm"))]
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
                            .font_family(theme.mono_font_family.clone())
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

pub(super) fn wrapped(text: &str) -> String {
    let mut result = String::new();
    for (index, c) in visible_text(text).chars().enumerate() {
        if index > 0 && index % 16 == 0 {
            result.push('\u{200B}');
        }
        result.push(c);
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_long_address_wraps_at_dots_and_stays_complete() {
        let site = "https://sign-in.accounts.grove-market.example:8443";
        assert!(long_site(site));
        let shown = breaks_after(site, '.');
        assert_eq!(shown.matches('\u{200B}').count(), 3);
        assert_eq!(shown.replace(['\u{200B}', '\u{2060}'], ""), site);
    }
}
