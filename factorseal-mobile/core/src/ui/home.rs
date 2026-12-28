use super::*;
use std::ops::Range;
const ROW: gpui::Rems = gpui::rems(4.);
const KINDS: [Kind; 10] = [
    Kind::Login,
    Kind::Card,
    Kind::SecureNote,
    Kind::Identity,
    Kind::BankAccount,
    Kind::Passport,
    Kind::SshKey,
    Kind::ApiCredential,
    Kind::Document,
    Kind::Generic,
];

// An empty list means nothing until it has loaded.
pub(super) enum List {
    Loading,
    Ready,
    Failed(String),
}

fn label(kind: Kind) -> &'static str {
    crate::items::kind_to_core(kind).label()
}

fn glyph(kind: Kind) -> &'static [u8] {
    match kind {
        Kind::Login => controls::GLOBE,
        Kind::Card => controls::CARD,
        Kind::SecureNote => controls::LINES,
        Kind::Identity => controls::USER,
        Kind::BankAccount => controls::BANK,
        Kind::Passport => controls::BOOK,
        Kind::SshKey => controls::TERMINAL,
        Kind::ApiCredential => controls::KEY,
        Kind::Document => controls::FILE,
        Kind::Generic => controls::MORE,
    }
}

pub(super) const STAR: &[u8] = br#"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24"><path d="m12 1.8 3.1 6.4 7 .96-5.1 5 1.2 7L12 17.78 5.8 21.2l1.2-7-5.1-5 7-.96z"/></svg>"#;

// Search the metadata returned by Items. No item or concealed field is opened.
fn matches(item: &Summary, terms: &[&str]) -> bool {
    if terms.is_empty() {
        return true;
    }
    let fields = [
        item.title.to_lowercase(),
        item.username.as_deref().unwrap_or_default().to_lowercase(),
        item.website.as_deref().unwrap_or_default().to_lowercase(),
        label(item.kind).to_lowercase(),
    ];
    terms
        .iter()
        .all(|term| fields.iter().any(|value| value.contains(term)))
}

struct Results<'a> {
    favorites: Vec<&'a Summary>,
    others: Vec<&'a Summary>,
}

fn results<'a>(items: &'a [Summary], terms: &[&str]) -> Results<'a> {
    let (favorites, others) = items
        .iter()
        .filter(|item| matches(item, terms))
        .partition(|item| item.favorite);
    Results { favorites, others }
}

/// The rows to build for a list of `count` rows, all `row` pixels high. Rows
/// outside the screen become empty space, so a large vault scrolls smoothly.
/// The controls above the list move it down by a few rows at most.
#[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
fn rows_on_screen(scrolled: f32, height: f32, row: f32, count: usize) -> Range<usize> {
    const ABOVE: usize = 10;
    const BELOW: usize = 4;
    let rows = |pixels: f32| (pixels.max(0.) / row) as usize;
    let fits = rows(height) + 1;
    let first = rows(scrolled).min(count.saturating_sub(fits));
    first.saturating_sub(ABOVE)..(first + fits + BELOW).min(count)
}

fn detail<'a>(item: &'a Summary, terms: &[&str]) -> &'a str {
    let username = item.username.as_deref().filter(|s| !s.trim().is_empty());
    let website = item.website.as_deref().filter(|s| !s.trim().is_empty());
    if let Some(site) = website
        && terms.iter().any(|term| site.to_lowercase().contains(term))
    {
        return site;
    }
    username.or(website).unwrap_or_else(|| label(item.kind))
}

// Identify the actual item being acted on, not a possibly stale search result.
fn action_hint(item: &Item) -> Option<String> {
    match item.kind {
        Kind::Card => item::template_field(item, "number")?
            .2
            .ending
            .as_ref()
            .map(|tail| format!("•••• {tail}")),
        Kind::Login => item::template_field(item, "username")
            .filter(|(_, _, f)| !f.concealed)
            .and_then(|(_, _, f)| f.value.as_ref()?.as_str())
            .filter(|s| !s.trim().is_empty())
            .map(str::to_owned)
            .or_else(|| item.website.clone()),
        _ => None,
    }
}

fn shortcuts(item: &Item) -> Vec<(&Section, &Field, &'static str)> {
    let mut buttons = Vec::new();
    let primary = match item.kind {
        Kind::Card => &[("number", "Copy card number")][..],
        Kind::Generic => &[("password", "Copy secret value")],
        Kind::Login => &[("username", "Copy username"), ("password", "Copy password")],
        _ => &[("username", "Copy username")],
    };
    for &(id, action) in primary {
        if let Some((_, section, field)) = item::template_field(item, id)
            && field.filled
            && field.kind != FieldType::Totp
        {
            buttons.push((section, field, action));
        }
    }
    if let Some((_, section, field)) =
        item::unique_field(item, |f| f.kind == FieldType::Totp && f.filled)
    {
        buttons.push((section, field, "Copy one-time password"));
    }
    buttons
}

impl Mobile {
    pub(super) fn item_tile(&self, kind: Kind) -> Div {
        div()
            .flex_none()
            .size(px(42.))
            .flex()
            .items_center()
            .justify_center()
            .rounded_xl()
            .bg(self.colors.panel)
            .child(
                svg()
                    .data(glyph(kind))
                    .size(px(20.))
                    .text_color(self.colors.fg),
            )
    }

    pub(super) fn show_picker(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        window.blur(cx);
        self.menu = Some(Menu::New);
        cx.notify();
    }

    fn vault_row(&self, item: &Summary, terms: &[&str], cx: &mut Context<Self>) -> Div {
        let id = item.id.clone();
        let panel = self.colors.panel;
        let subtitle = detail(item, terms).to_owned();
        let title = if item.title.trim().is_empty() {
            label(item.kind).to_owned()
        } else {
            item.title.clone()
        };
        let accessible = if item.favorite {
            format!("{title}, {subtitle}, favorite")
        } else {
            format!("{title}, {subtitle}")
        };
        let open_id = id.clone();
        let open = div()
            .id(format!("vault-row-{id}"))
            .role(Role::Button)
            .aria_label(accessible)
            .flex()
            .items_center()
            .gap_3()
            .h_full()
            .min_w_0()
            .flex_1()
            .rounded_lg()
            .px_2()
            .relative()
            .bg(self.colors.bg)
            .when(
                !self.preferences.reduced_motion && !cx.reduce_motion(),
                |row| row.transitions(|t| t.bg(gpui::Motion::new(Duration::from_millis(115)))),
            )
            .active(move |s| s.bg(panel))
            .when(
                !self.preferences.reduced_motion && !cx.reduce_motion(),
                |r| r.relative().child(self.contact(cx)),
            )
            .child(self.item_tile(item.kind))
            .child(
                div()
                    .flex()
                    .flex_col()
                    .min_w_0()
                    .flex_1()
                    .child(
                        div()
                            .truncate()
                            .font_weight(FontWeight::SEMIBOLD)
                            .child(title),
                    )
                    .child(
                        div()
                            .truncate()
                            .text_sm()
                            .text_color(self.colors.muted)
                            .child(subtitle),
                    ),
            )
            .child({
                let quick = id.clone();
                Self::hold_action(
                    false,
                    move |this, cx| this.show_quick_actions(quick.clone(), cx),
                    cx,
                )
            })
            .on_click(cx.listener(move |this, _, _, cx| {
                if !this.busy && this.epoch == EPOCH.load(Ordering::Acquire) {
                    this.open_item(open_id.clone(), cx);
                }
            }));
        // The actions button owns its end of the row, including the outer
        // padding. Tapping beside the dots must not open the item.
        let more = self
            .icon_button(
                format!("actions-{id}"),
                format!("Actions for {}", item.title),
                controls::MORE,
                move |this, _, cx| this.show_quick_actions(id.clone(), cx),
                cx,
            )
            .w(px(64.))
            .h_full();
        div()
            .flex()
            .flex_none()
            .w_full()
            .h(ROW)
            .child(open)
            .child(more)
    }

    pub(super) fn show_quick_actions(&mut self, id: String, cx: &mut Context<Self>) {
        self.request(Request::Item { id }, cx, |this, response, window, cx| {
            if let Response::Item { item } = response
                && matches!(this.page, Page::Home)
            {
                window.blur(cx);
                this.quick = Some(item);
            }
        });
    }

    pub(super) fn action_header(
        &self,
        item: &Item,
        title: &str,
        dismiss: bool,
        cx: &mut Context<Self>,
    ) -> Div {
        div()
            .flex()
            .items_center()
            .gap_3()
            .child(self.item_tile(item.kind))
            .child(
                div()
                    .flex_1()
                    .min_w_0()
                    .flex()
                    .flex_col()
                    .child(
                        div()
                            .text_lg()
                            .font_weight(FontWeight::SEMIBOLD)
                            .say(breakable(&activity::visible_text(title))),
                    )
                    .when_some(action_hint(item), |d, hint| {
                        d.child(
                            div()
                                .text_sm()
                                .text_color(self.colors.muted)
                                .say(breakable(&activity::visible_text(&hint))),
                        )
                    }),
            )
            .when(dismiss, |d| {
                d.child(self.icon_button(
                    "dismiss",
                    "Close actions",
                    controls::CLOSE,
                    |this, _, cx| this.dismiss_sheet(cx),
                    cx,
                ))
            })
    }

    pub(super) fn quick_actions(&self, item: &Item, cx: &mut Context<Self>) -> Stateful<Div> {
        let mut sheet = div()
            .id("actions")
            .occlude()
            .flex()
            .flex_col()
            .w_full()
            .max_h(gpui::relative(0.85))
            .overflow_y_scroll()
            .rounded_t_2xl()
            .bg(self.colors.bg)
            .child(self.grip(cx))
            .px_4()
            .pb_4()
            .gap_2()
            .child(self.action_header(item, &item.title, true, cx));
        sheet = self.quick_copies(sheet, item, cx);
        sheet = sheet.child(
            self.button(
                "quick-favorite",
                if item.favorite {
                    "Remove from favorites"
                } else {
                    "Add to favorites"
                },
                |this, _, cx| {
                    if let Some(item) = this.quick.take() {
                        this.request(
                            Request::Favorite {
                                id: item.id.clone(),
                                favorite: !item.favorite,
                            },
                            cx,
                            |this, _, _, cx| this.refresh_list(cx),
                        );
                    }
                },
                cx,
            )
            .flex_row_reverse()
            .justify_start()
            .gap_3()
            .bg(self.colors.bg)
            .child(
                svg()
                    .data(if item.favorite { STAR } else { controls::STAR })
                    .size(px(19.))
                    .text_color(self.colors.fg),
            ),
        );
        sheet = sheet.child(
            self.button(
                "quick-edit",
                "Edit item",
                |this, _, cx| {
                    if let Some(item) = this.quick.take() {
                        this.edit_item(
                            Request::Edit {
                                id: item.id.clone(),
                            },
                            cx,
                        );
                    }
                },
                cx,
            )
            .flex_row_reverse()
            .justify_start()
            .gap_3()
            .bg(self.colors.bg)
            .child(
                svg()
                    .data(controls::PENCIL)
                    .size(px(19.))
                    .text_color(self.colors.fg),
            ),
        );
        self.sheet(sheet, cx)
    }
    fn quick_copies(
        &self,
        mut sheet: Stateful<Div>,
        item: &Item,
        cx: &mut Context<Self>,
    ) -> Stateful<Div> {
        for (section, field, label) in shortcuts(item) {
            let section_id = section.id.clone();
            let field_id = field.id.clone();
            let code = field.kind == FieldType::Totp;
            sheet = sheet.child(
                self.button(
                    format!("quick-{section_id}-{field_id}"),
                    label,
                    move |this, _, cx| {
                        if let Some(item) = this.quick.take() {
                            this.copy_quick(&item, section_id.clone(), field_id.clone(), code, cx);
                        }
                    },
                    cx,
                )
                .flex_row_reverse()
                .justify_start()
                .gap_3()
                .bg(self.colors.bg)
                .child(
                    svg()
                        .data(controls::COPY)
                        .size(px(19.))
                        .text_color(self.colors.fg),
                ),
            );
        }
        sheet
    }

    fn copy_quick(
        &mut self,
        item: &Item,
        section: String,
        field: String,
        code: bool,
        cx: &mut Context<Self>,
    ) {
        if code {
            self.copy_code(item, section, field, None, cx);
        } else {
            let id = item.id.clone();
            let feedback = match field.as_str() {
                "username" => "Username copied",
                "password" if item.kind == Kind::Generic => "Secret value copied",
                "password" => "Password copied",
                _ => "Card number copied",
            };
            self.request(
                Request::Reveal {
                    id,
                    section,
                    field,
                    version: item.version.clone(),
                },
                cx,
                move |this, response, _, _| {
                    if let Response::Value { value } = response {
                        this.copy(&value.0, Some(feedback));
                    }
                },
            );
        }
    }

    pub(super) fn searching(&self, cx: &App) -> bool {
        self.inputs
            .get("search")
            .is_some_and(|s| !s.read(cx).value().is_empty())
    }

    pub(super) fn clear_search(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.set_value("search", "", window, cx);
        cx.notify();
    }

    pub(super) fn home_screen(&mut self, window: &mut Window, cx: &mut Context<Self>) -> Div {
        let search = self.input("search", "", "Search secrets", false, window, cx);
        self.vault_list(search, &self.value("search", cx), &self.scroll, window, cx)
    }

    pub(super) fn vault_preview(
        &self,
        window: &Window,
        clear: bool,
        scroll: &ScrollHandle,
        cx: &mut Context<Self>,
    ) -> Div {
        let query = if clear {
            String::new()
        } else {
            self.value("search", cx)
        };
        let search = div()
            .truncate()
            .px_3()
            .when(query.is_empty(), |d| d.text_color(self.colors.muted))
            .child(if query.is_empty() {
                "Search secrets".to_owned()
            } else {
                query.clone()
            });
        self.vault_list(search.into_any_element(), &query, scroll, window, cx)
    }

    fn vault_list(
        &self,
        search: AnyElement,
        query: &str,
        scroll: &ScrollHandle,
        window: &Window,
        cx: &mut Context<Self>,
    ) -> Div {
        let query = query.to_lowercase();
        if self.items.is_empty() {
            match &self.list {
                List::Loading => return div(),
                List::Failed(reason) => return self.list_failed(reason, cx),
                List::Ready if query.is_empty() => return self.empty_results(false, cx),
                List::Ready => {}
            }
        }
        let search = self.vault_actions(search, &query, window, cx);
        let terms: Vec<_> = query.split_whitespace().collect();
        let Results { favorites, others } = results(&self.items, &terms);
        let count = favorites.len() + others.len();
        let row = ROW.to_pixels(window.rem_size());
        let shown = rows_on_screen(
            -f32::from(scroll.offset().y),
            f32::from(window.viewport_size().height),
            f32::from(row),
            count,
        );
        let split = favorites.len();
        let mut list = div().flex().flex_col().w_full();
        for (pinned, start, group) in [(true, 0, favorites), (false, split, others)] {
            if group.is_empty() {
                continue;
            }
            if split > 0 {
                if !pinned {
                    list = list.child(div().mx_2().mt_2().h(px(1.)).bg(self.colors.line));
                }
                list = list.child(
                    div()
                        .flex()
                        .items_center()
                        .gap_2()
                        .px_2()
                        .pt_3()
                        .pb_1()
                        .text_sm()
                        .font_weight(FontWeight::SEMIBOLD)
                        .text_color(self.colors.muted)
                        .when(pinned, |header| {
                            header.child(
                                svg()
                                    .data(controls::STAR)
                                    .size(px(16.))
                                    .text_color(self.colors.muted),
                            )
                        })
                        .say(if pinned { "Favorites" } else { "Other items" }),
                );
            }
            let from = shown.start.clamp(start, start + group.len()) - start;
            let to = shown.end.clamp(start, start + group.len()) - start;
            let space = |rows: usize| div().flex_none().h(row * rows);
            list = list
                .child(space(from))
                .children(
                    group[from..to]
                        .iter()
                        .map(|item| self.vault_row(item, &terms, cx)),
                )
                .child(space(group.len() - to));
        }
        let screen = div().flex().flex_col().gap_2().w_full().child(search);
        #[cfg(target_os = "android")]
        let screen = screen.children(terms.is_empty().then(|| self.autofill_offer(cx)).flatten());
        if count == 0 {
            return screen.child(self.empty_results(!terms.is_empty(), cx));
        }
        screen.child(list)
    }

    fn vault_actions(
        &self,
        search: AnyElement,
        query: &str,
        window: &Window,
        cx: &mut Context<Self>,
    ) -> Div {
        let search = self.search_bar(search, query, window, cx);
        let new = self
            .button_surface(
                "add-item",
                "New item",
                gpui::Corners::all(0.75),
                Self::show_picker,
                cx,
            )
            .h(px(54.))
            .px_3()
            .gap_1()
            .border_1()
            .border_color(self.colors.line)
            .font_weight(FontWeight::SEMIBOLD)
            .child(
                svg()
                    .data(controls::PLUS)
                    .size(px(20.))
                    .text_color(self.colors.fg),
            )
            .child("New");
        div()
            .flex()
            .items_center()
            .gap_2()
            .child(div().flex_1().min_w_0().child(search))
            .child(new)
    }

    fn search_bar(
        &self,
        search: AnyElement,
        query: &str,
        window: &Window,
        cx: &mut Context<Self>,
    ) -> Div {
        let focus = self
            .inputs
            .get("search")
            .map(|input| input.focus_handle(cx));
        self.input_group("search", window, cx)
            .child(
                div()
                    .flex()
                    .items_center()
                    .pl_3()
                    .h(px(52.))
                    .when_some(focus, |area, handle| {
                        area.on_mouse_down(MouseButton::Left, move |_, window, cx| {
                            window.focus(&handle, cx);
                        })
                    })
                    .child(
                        svg()
                            .data(controls::SEARCH)
                            .size(px(20.))
                            .flex_none()
                            .text_color(self.colors.muted),
                    ),
            )
            .child(div().min_w_0().flex_1().overflow_hidden().child(search))
            .when(!query.is_empty(), |d| {
                d.child(self.icon_button(
                    "reset-query",
                    "Clear search",
                    controls::CLOSE,
                    Self::clear_search,
                    cx,
                ))
            })
    }

    fn list_failed(&self, reason: &str, cx: &mut Context<Self>) -> Div {
        div()
            .flex()
            .flex_col()
            .items_center()
            .gap_3()
            .py_8()
            .child(
                div()
                    .font_weight(FontWeight::SEMIBOLD)
                    .say("Could not load your items"),
            )
            .child(
                div()
                    .text_center()
                    .text_color(self.colors.muted)
                    .say(breakable(reason)),
            )
            .child(self.button(
                "retry-list",
                "Try again",
                |this, _, cx| this.refresh_list(cx),
                cx,
            ))
    }

    fn empty_results(&self, searching: bool, cx: &mut Context<Self>) -> Div {
        let mut empty = div().flex().flex_col().items_center().gap_3().py_8();
        if searching {
            return empty
                .child(
                    div()
                        .font_weight(FontWeight::SEMIBOLD)
                        .say("No matching items"),
                )
                .child(self.button("reset-filter", "Clear search", Self::clear_search, cx));
        }
        empty = empty.child(
            div()
                .w_full()
                .px_1()
                .text_xl()
                .font_weight(FontWeight::SEMIBOLD)
                .say("Add an item"),
        );
        for kind in [Kind::Login, Kind::Card, Kind::SecureNote] {
            empty = empty.child(
                self.button_surface(
                    label(kind),
                    label(kind),
                    gpui::Corners::all(0.75),
                    move |this, window, cx| {
                        window.blur(cx);
                        this.new_item(kind, cx);
                    },
                    cx,
                )
                .w_full()
                .min_h(px(60.))
                .justify_start()
                .px_4()
                .gap_3()
                .child(
                    svg()
                        .data(glyph(kind))
                        .size(px(22.))
                        .text_color(self.colors.fg),
                )
                .child(div().flex_1().child(label(kind)))
                .child(
                    svg()
                        .data(controls::PLUS)
                        .size(px(19.))
                        .text_color(self.colors.muted),
                ),
            );
        }
        empty
            .child(
                self.button("add-first", "More item types", Self::show_picker, cx)
                    .bg(gpui::transparent_black()),
            )
            .child(self.import_button(cx))
    }

    fn import_button(&self, cx: &mut Context<Self>) -> Stateful<Div> {
        self.button(
            "import-from-app",
            "Import from another app",
            Self::import_from_app,
            cx,
        )
        .bg(gpui::transparent_black())
    }

    pub(super) fn new_sheet(&self, cx: &mut Context<Self>) -> Stateful<Div> {
        let current = match &self.page {
            Page::Item(page) => Some(page.kind()),
            _ => None,
        };
        let mut sheet = div()
            .id("new-item")
            .occlude()
            .w_full()
            .max_h(gpui::relative(0.90))
            .overflow_y_scroll()
            .flex()
            .flex_col()
            .rounded_t_2xl()
            .bg(self.colors.bg)
            .px_4()
            .pb_4()
            .gap_2()
            .child(self.grip(cx))
            .child(
                div()
                    .flex()
                    .flex_none()
                    .items_center()
                    .justify_between()
                    .child(div().text_xl().font_weight(FontWeight::SEMIBOLD).say(
                        if current.is_some() {
                            "Change item type"
                        } else {
                            "New item"
                        },
                    ))
                    .child(self.icon_button(
                        "cancel-new",
                        "Cancel",
                        controls::CLOSE,
                        |this, _, cx| this.dismiss_sheet(cx),
                        cx,
                    )),
            );
        for pair in KINDS.chunks(2) {
            let mut row = div().flex().flex_none().items_stretch().gap_2();
            for &kind in pair {
                row = row.child(
                    self.choice_tile(
                        label(kind),
                        glyph(kind),
                        current.map(|value| value == kind),
                        move |this, _, cx| {
                            this.menu = None;
                            this.new_item(kind, cx);
                        },
                        cx,
                    )
                    .min_h(px(60.)),
                );
            }
            sheet = sheet.child(row);
        }
        if current.is_none() {
            sheet = sheet.child(self.import_button(cx).flex_none());
        }
        self.sheet(sheet, cx)
    }
}

#[cfg(test)]
mod tests {
    use super::{KINDS, Kind, Summary, detail, glyph, label, results, rows_on_screen};

    #[test]
    fn shortcuts_never_guess_between_two_credentials_or_use_a_field_label_as_an_action() {
        use factorseal::personal::{
            PersonalField, PersonalFieldType as T, PersonalSecret, PersonalSection,
        };
        let mut login = PersonalSecret::login("Test".into(), "https://example.invalid", "alex");
        login.set_password("sample");
        login.sections[0].fields[1].label = "Username".into();
        login.set_one_time_password("JBSWY3DPEHPK3PXP");
        let view = crate::items::view(&login, None, false);
        let labels = |i| {
            super::shortcuts(i)
                .into_iter()
                .map(|(_, _, label)| label)
                .collect::<Vec<_>>()
        };
        assert_eq!(
            labels(&view),
            ["Copy username", "Copy password", "Copy one-time password"]
        );
        login.sections.push(PersonalSection {
            id: "custom".into(),
            label: "Extra".into(),
            fields: vec![
                PersonalField::new("password", "Other", T::Concealed, "another"),
                PersonalField::new("totp-2", "Other code", T::Totp, "another"),
            ],
        });
        assert_eq!(
            labels(&crate::items::view(&login, None, false)),
            ["Copy username"]
        );
    }

    fn summary() -> Summary {
        Summary {
            id: "1".into(),
            title: "Особистий".into(),
            username: Some("name@example.org".into()),
            website: Some("accounts.example.net".into()),
            kind: Kind::Login,
            updated_at: None,
            favorite: false,
        }
    }

    #[test]
    fn search_matches_terms_across_fields_and_respects_favorites() {
        let mut favorite = summary();
        favorite.favorite = true;
        favorite.id = "2".to_owned();
        let items = [summary(), favorite];
        let terms = ["особ", "name", "login", "accounts"];
        let found = results(&items, &terms);
        assert_eq!(found.favorites[0].id, "2");
        assert_eq!(found.others[0].id, "1");
        let missing = results(&items, &["missing"]);
        assert!(missing.favorites.is_empty() && missing.others.is_empty());
    }

    #[test]
    fn only_rows_near_the_screen_are_built() {
        let rows = |scrolled, count| rows_on_screen(scrolled, 800., 64., count);
        assert_eq!(rows(0., 5), 0..5);
        assert_eq!(rows(0., 500), 0..17);
        assert_eq!(rows(6400., 500), 90..117);
        // A list that shrank under an old position still shows its end.
        assert_eq!(rows(32_000., 20), 0..20);
        assert_eq!(rows(-40., 0), 0..0);
    }

    #[test]
    fn subtitle_shows_the_matching_site_and_ignores_empty_metadata() {
        let mut item = summary();
        assert_eq!(detail(&item, &[]), "name@example.org");
        assert_eq!(detail(&item, &["accounts"]), "accounts.example.net");
        item.username = Some(" ".into());
        item.website = None;
        assert_eq!(detail(&item, &[]), "Login");
    }

    #[test]
    fn each_template_has_a_distinct_picker_entry() {
        let names: std::collections::HashSet<_> = KINDS.iter().copied().map(label).collect();
        assert_eq!(
            names.len(),
            factorseal::personal::PersonalSecretKind::ALL.len()
        );
        for kind in KINDS {
            assert!(glyph(kind).starts_with(b"<svg "));
        }
    }
}
