use std::{collections::HashMap, path::PathBuf};

use factorseal::transfer::{
    UnusableData,
    import_plan::{ImportChange, ImportChoice, ImportComparison, ImportValue, ReviewItem},
};

use super::*;
use crate::runtime::{ReviewedImport, TransferSummary};

const SEARCH_THRESHOLD: usize = 10;

#[derive(Clone, Copy, PartialEq, Eq)]
enum ReviewGroup {
    New,
    Changed,
    Current,
}

impl ReviewGroup {
    fn of(item: &ReviewItem) -> Self {
        if !item.existing {
            Self::New
        } else if item.changes.is_empty() {
            Self::Current
        } else {
            Self::Changed
        }
    }

    const fn label(self) -> &'static str {
        match self {
            Self::New => "New",
            Self::Changed => "Changed",
            Self::Current => "Up to date",
        }
    }
}

#[derive(Clone, Copy)]
enum ReviewRow {
    Group(ReviewGroup),
    Item(usize),
}

pub(super) struct ImportReview {
    prepared: Option<ReviewedImport>,
    items: Vec<ReviewItem>,
    choices: Vec<ImportChoice>,
    details: HashMap<usize, Vec<ImportComparison>>,
    order: Vec<usize>,
    visible: Vec<usize>,
    rows: Vec<ReviewRow>,
    list: gpui::ListState,
    query: String,
    show_current: bool,
    pub(super) reset_search: bool,
    is_restore: bool,
    path: Option<PathBuf>,
    #[cfg(feature = "apple-credential-exchange")]
    pub(super) system: Option<u64>,
}

impl ImportReview {
    pub(super) fn new(prepared: ReviewedImport, is_restore: bool, path: Option<PathBuf>) -> Self {
        let items = prepared.items().to_vec();
        let choices = items
            .iter()
            .map(|item| {
                if item.existing {
                    ImportChoice::Skip
                } else {
                    ImportChoice::Add
                }
            })
            .collect();
        let mut order: Vec<_> = (0..items.len()).collect();
        order.sort_by_cached_key(|&index| {
            vault_entry_label(&items[index].item.metadata)
                .0
                .to_lowercase()
        });
        let mut review = Self {
            prepared: Some(prepared),
            items,
            choices,
            details: HashMap::new(),
            order,
            visible: Vec::new(),
            rows: Vec::new(),
            list: gpui::ListState::new(0, gpui::ListAlignment::Top, px(400.)),
            query: String::new(),
            show_current: false,
            reset_search: true,
            is_restore,
            path,
            #[cfg(feature = "apple-credential-exchange")]
            system: None,
        };
        review.filter("");
        review
    }

    pub(super) fn filter(&mut self, query: &str) {
        query.trim().clone_into(&mut self.query);
        let query = self.query.to_lowercase();
        self.visible = self
            .order
            .iter()
            .copied()
            .filter(|&index| {
                let metadata = &self.items[index].item.metadata;
                let (title, _) = vault_entry_label(metadata);
                [
                    Some(title.as_str()),
                    metadata.display_username.as_deref(),
                    metadata.display_website.as_deref(),
                ]
                .into_iter()
                .flatten()
                .any(|value| value.to_lowercase().contains(&query))
            })
            .collect();
        self.details.clear();
        self.layout();
    }

    fn layout(&mut self) {
        self.rows.clear();
        for group in [ReviewGroup::New, ReviewGroup::Changed, ReviewGroup::Current] {
            let members = self.members(group);
            if !members.is_empty() {
                self.rows.push(ReviewRow::Group(group));
                if group != ReviewGroup::Current || self.show_current {
                    self.rows.extend(members.into_iter().map(ReviewRow::Item));
                }
            }
        }
        self.list.reset(self.rows.len());
    }

    fn members(&self, group: ReviewGroup) -> Vec<usize> {
        self.visible
            .iter()
            .copied()
            .filter(|&index| ReviewGroup::of(&self.items[index]) == group)
            .collect()
    }

    #[cfg(feature = "apple-credential-exchange")]
    pub(super) fn system(prepared: ReviewedImport, generation: u64) -> Self {
        Self {
            system: Some(generation),
            ..Self::new(prepared, false, None)
        }
    }

    pub(super) fn scroll(&self, forward: bool) {
        self.list.scroll_by(px(if forward { 80. } else { -80. }));
    }

    pub(super) fn has_search(&self) -> bool {
        self.items.len() > SEARCH_THRESHOLD
    }

    pub(super) fn search_placeholder(&self) -> String {
        format!("Search {} items", self.items.len())
    }

    fn selected(&self) -> usize {
        self.choices
            .iter()
            .filter(|choice| **choice != ImportChoice::Skip)
            .count()
    }

    fn up_to_date(&self) -> bool {
        self.items
            .iter()
            .all(|item| ReviewGroup::of(item) == ReviewGroup::Current)
    }

    fn file_name(&self) -> Option<gpui::SharedString> {
        file_name(self.path.as_deref())
    }
}

pub(super) fn file_name(path: Option<&std::path::Path>) -> Option<gpui::SharedString> {
    path.and_then(std::path::Path::file_name)
        .map(|name| name.to_string_lossy().into_owned().into())
}

fn items_label(count: usize) -> String {
    format!("{count} {}", if count == 1 { "item" } else { "items" })
}

pub(super) const fn retained_label(data: UnusableData) -> &'static str {
    match data {
        UnusableData::Passkeys => "Passkeys",
        UnusableData::PasswordHistory => "Password history",
        UnusableData::WebsiteMatching => "Website match rules",
        UnusableData::PasswordReprompt => "Password re-prompt settings",
        UnusableData::FieldTypes => "Custom field types",
        UnusableData::Other => "Other source data",
    }
}

fn change_label(change: &ImportChange) -> &str {
    match change {
        ImportChange::Title => "Title",
        ImportChange::Kind => "Item type",
        ImportChange::Notes => "Notes",
        ImportChange::Folder => "Folder",
        ImportChange::Tags => "Tags",
        ImportChange::Favorite => "Favorite",
        ImportChange::Archived => "Archived",
        ImportChange::Source => "Other data",
        ImportChange::Field(label) => label,
        ImportChange::OtherFields => "Other fields",
        ImportChange::Passkeys => "Passkeys",
    }
}

fn changed_summary(changes: &[ImportChange]) -> String {
    let mut labels: Vec<&str> = Vec::new();
    for change in changes
        .iter()
        .filter(|change| **change != ImportChange::Source)
    {
        let label = change_label(change);
        if !labels.contains(&label) {
            labels.push(label);
        }
    }
    if labels.is_empty() {
        labels.push(change_label(&ImportChange::Source));
    }
    format!("Changed: {}", labels.join(", "))
}

fn item_subtitle(item: &ReviewItem, kind: String) -> String {
    if ReviewGroup::of(item) == ReviewGroup::Changed {
        return changed_summary(&item.changes);
    }
    let metadata = &item.item.metadata;
    [&metadata.display_username, &metadata.display_website]
        .into_iter()
        .flatten()
        .find(|value| !value.is_empty())
        .cloned()
        .unwrap_or(kind)
}

fn has_comparisons(item: &ReviewItem) -> bool {
    item.changes
        .iter()
        .any(|change| *change != ImportChange::Source)
}

pub(super) fn render_kept_data(data: &[UnusableData], cx: &App) -> gpui::AnyElement {
    let muted = cx.theme().muted_foreground;
    let names = data
        .iter()
        .copied()
        .map(retained_label)
        .collect::<Vec<_>>()
        .join(", ");
    item_editor::field_row("kept-from-import", false, cx)
        .child(item_editor::field_label(
            gpui_component::Icon::from(Glyph::Archive)
                .size(rems(1.))
                .text_color(muted),
            "Kept from import",
            muted,
        ))
        .child(
            item_editor::field_body().child(
                div()
                    .min_h_8()
                    .px_3()
                    .py_1p5()
                    .whitespace_normal()
                    .child(names),
            ),
        )
        .into_any_element()
}

impl DesktopView {
    pub(super) fn open_import_review(&mut self, review: ImportReview) {
        self.transfer_busy = false;
        self.transfer_notice = None;
        if self.is_unsealed() {
            self.import_review = Some(review);
        }
    }

    pub(super) fn cancel_import_review(&mut self, cx: &mut Context<Self>) {
        if self.transfer_busy {
            return;
        }
        #[cfg(feature = "apple-credential-exchange")]
        if self
            .import_review
            .as_ref()
            .is_some_and(|review| review.system.is_some())
        {
            self.cancel_system_transfer();
        }
        self.import_review = None;
        self.transfer_notice = None;
        cx.notify();
    }

    fn choose_import_items(&mut self, indices: &[usize], selected: bool, cx: &mut Context<Self>) {
        if self.transfer_busy {
            return;
        }
        if let Some(review) = &mut self.import_review {
            for &index in indices {
                review.choices[index] = match (selected, ReviewGroup::of(&review.items[index])) {
                    (false, _) | (true, ReviewGroup::Current) => ImportChoice::Skip,
                    (true, ReviewGroup::Changed) => ImportChoice::Replace,
                    (true, ReviewGroup::New) => ImportChoice::Add,
                };
            }
        }
        cx.notify();
    }

    fn show_current_imports(&mut self, cx: &mut Context<Self>) {
        if let Some(review) = &mut self.import_review {
            review.show_current = !review.show_current;
            review.layout();
        }
        cx.notify();
    }

    fn confirm_import_review(&mut self, cx: &mut Context<Self>) {
        if self.transfer_busy {
            return;
        }
        let Snapshot::Unsealed { metadata, .. } = &self.snapshot else {
            return;
        };
        let metadata = metadata.clone();
        let Some(review) = &mut self.import_review else {
            return;
        };
        if review.selected() == 0 {
            return;
        }
        let Some(prepared) = review.prepared.take() else {
            return;
        };
        let choices = review.choices.clone();
        let restore = review.is_restore;
        let path = review.path.clone().unwrap_or_default();
        #[cfg(feature = "apple-credential-exchange")]
        let system = review.system;
        let generation = self.transfer_generation;
        review.details.clear();
        self.transfer_busy = true;
        let runtime = Arc::clone(&self.runtime);
        cx.spawn(async move |view, cx| {
            let result = crate::platform::unblock(move || {
                runtime.commit_import(&metadata, prepared, &choices)
            })
            .await
            .map(|(summary, contents)| TransferCompletion {
                summary: Some(summary),
                contents: Some(contents),
                path,
            });
            let _ = view.update(cx, |view, cx| {
                if view.transfer_generation != generation || !view.is_unsealed() {
                    return;
                }
                #[cfg(feature = "apple-credential-exchange")]
                if let Some(generation) = system
                    && !view.finish_system_import(generation)
                {
                    return;
                }
                view.import_review = None;
                view.finish_transfer(true, restore, result, cx);
                cx.notify();
            });
        })
        .detach();
        cx.notify();
    }

    fn render_import_header(
        icon: impl Into<gpui_component::Icon>,
        title: &'static str,
        file_name: Option<gpui::SharedString>,
        actions: impl IntoIterator<Item = Button>,
        cx: &App,
    ) -> Div {
        let theme = cx.theme();
        h_flex()
            .w_full()
            .min_w_0()
            .items_center()
            .flex_wrap()
            .gap_x_4()
            .gap_y_3()
            .child(
                Self::section_header_tile(
                    icon_tile(56. / 16., theme).child(
                        icon.into()
                            .size(rems(28. / 16.))
                            .text_color(theme.foreground),
                    ),
                    Self::section_title(title),
                    file_name,
                    cx,
                )
                .flex_grow(1.)
                .flex_basis(rems(14.)),
            )
            .child(
                h_flex()
                    .ml_auto()
                    .flex_wrap()
                    .justify_end()
                    .gap_2()
                    .children(actions),
            )
    }

    fn render_import_message(
        icon: IconName,
        title: &'static str,
        action: Option<Button>,
        cx: &App,
    ) -> Div {
        let theme = cx.theme();
        v_flex()
            .flex_1()
            .min_h_0()
            .w_full()
            .items_center()
            .justify_center()
            .gap_1p5()
            .pb_10()
            .child(
                gpui_component::Icon::new(icon)
                    .size(rems(2.25))
                    .mb_1p5()
                    .text_color(theme.foreground),
            )
            .child(div().text_heading().font_semibold().child(title))
            .children(action.map(|action| div().pt_3().child(action)))
    }

    pub(super) fn render_import_review(
        &self,
        review: &ImportReview,
        cx: &mut Context<Self>,
    ) -> Div {
        let theme = cx.theme().clone();
        let busy = self.transfer_busy;
        let title = if review.is_restore {
            "Review restore"
        } else {
            "Review import"
        };
        let close = || {
            button("close-import-review")
                .label("Close")
                .on_click(cx.listener(|view, _, _, cx| view.cancel_import_review(cx)))
        };
        let (actions, body) = if review.items.is_empty() {
            (
                vec![close()],
                Self::render_import_message(
                    IconName::Inbox,
                    "No items in this file",
                    Some(
                        button("choose-another-import")
                            .label("Choose another file")
                            .on_click(cx.listener(|view, _, _, cx| view.cancel_import_review(cx))),
                    ),
                    cx,
                ),
            )
        } else if review.up_to_date() {
            (
                vec![close()],
                Self::render_import_message(
                    IconName::CircleCheck,
                    "Everything is up to date",
                    None,
                    cx,
                ),
            )
        } else {
            let count = review.selected();
            let action = if review.is_restore {
                "Restore"
            } else {
                "Import"
            };
            let label = if count == 0 {
                action.to_owned()
            } else {
                format!("{action} {}", items_label(count))
            };
            let progress = if review.is_restore {
                "Restoring"
            } else {
                "Importing"
            };
            (
                vec![
                    button("cancel-import-review")
                        .label("Cancel")
                        .disabled(busy)
                        .on_click(cx.listener(|view, _, _, cx| view.cancel_import_review(cx))),
                    crate::controls::status_button("confirm-import-review", label, progress, busy)
                        .primary()
                        .disabled(busy || count == 0)
                        .on_click(cx.listener(|view, _, _, cx| view.confirm_import_review(cx))),
                ],
                self.render_import_list(review, cx),
            )
        };
        v_flex()
            .size_full()
            .min_w_0()
            .min_h_0()
            .gap_4()
            .child(Self::render_import_header(
                Glyph::Upload,
                title,
                review.file_name(),
                actions,
                cx,
            ))
            .when_some(
                match &self.transfer_notice {
                    Some(TransferNotice::Error(message)) => Some(message.clone()),
                    _ => None,
                },
                |page, message| page.child(error_banner(message, theme.danger)),
            )
            .child(body)
    }

    fn render_import_list(&self, review: &ImportReview, cx: &mut Context<Self>) -> Div {
        let theme = cx.theme().clone();
        let search = review.has_search().then(|| {
            controls::hover_field(
                "import-search-field",
                Input::new(&self.import_search)
                    .bg(theming::input_background(cx))
                    .prefix(search_icon(theme.muted_foreground)),
            )
        });
        let body = if review.visible.is_empty() {
            v_flex()
                .flex_1()
                .min_h_0()
                .w_full()
                .items_center()
                .justify_center()
                .pb_10()
                .text_color(theme.muted_foreground)
                .child(format!("No items match “{}”.", review.query))
        } else {
            let view = cx.entity().downgrade();
            div()
                .flex_1()
                .min_h_0()
                .w_full()
                .relative()
                .when(self.transfer_busy, |list| list.opacity(0.5))
                .child(
                    gpui::list(review.list.clone(), move |position, _, cx| {
                        view.update(cx, |view, cx| {
                            let Some(review) = &view.import_review else {
                                return div().into_any_element();
                            };
                            match review.rows.get(position) {
                                Some(ReviewRow::Group(group)) => {
                                    view.render_import_group(review, *group, position == 0, cx)
                                }
                                Some(ReviewRow::Item(index)) => {
                                    view.render_import_row(review, *index, cx)
                                }
                                None => div(),
                            }
                            .into_any_element()
                        })
                        .unwrap_or_else(|_| div().into_any_element())
                    })
                    .size_full(),
                )
                .vertical_scrollbar(&review.list)
        };
        v_flex()
            .flex_1()
            .min_h_0()
            .w_full()
            .gap_4()
            .children(search)
            .child(body)
    }

    fn render_import_group(
        &self,
        review: &ImportReview,
        group: ReviewGroup,
        first: bool,
        cx: &mut Context<Self>,
    ) -> Div {
        let theme = cx.theme().clone();
        let members = review.members(group);
        let count = div()
            .font_normal()
            .text_color(theme.muted_foreground)
            .child(members.len().to_string());
        let header = h_flex()
            .w_full()
            .h_8()
            .items_center()
            .gap_2p5()
            .px_0p5()
            .border_b_1()
            .border_color(theme.border)
            .font_semibold();
        let header = if group == ReviewGroup::Current {
            let open = review.show_current;
            header
                .id("show-current-imports")
                .cursor_pointer()
                .child(
                    gpui_component::Icon::new(if open {
                        IconName::ChevronDown
                    } else {
                        IconName::ChevronRight
                    })
                    .size(rems(1.))
                    .text_color(theme.muted_foreground),
                )
                .child(group.label())
                .child(count)
                .on_click(cx.listener(|view, _, _, cx| view.show_current_imports(cx)))
                .into_any_element()
        } else {
            let selected = members
                .iter()
                .filter(|&&index| review.choices[index] != ImportChoice::Skip)
                .count();
            let all = selected == members.len();
            header
                .child(self.render_group_checkbox(group, selected, all, members, cx))
                .child(group.label())
                .child(count)
                .into_any_element()
        };
        div().w_full().when(!first, Styled::pt_5).child(header)
    }

    fn render_group_checkbox(
        &self,
        group: ReviewGroup,
        selected: usize,
        all: bool,
        members: Vec<usize>,
        cx: &mut Context<Self>,
    ) -> Div {
        let theme = cx.theme();
        let busy = self.transfer_busy;
        div()
            .relative()
            .flex_none()
            .child(
                Checkbox::new(match group {
                    ReviewGroup::New => "choose-new-imports",
                    _ => "choose-changed-imports",
                })
                .checked(selected > 0)
                .accessibility_label(group.label())
                .disabled(busy)
                .on_click(cx.listener(move |view, _, _, cx| {
                    view.choose_import_items(&members, !all, cx);
                })),
            )
            .when(selected > 0 && !all, |checkbox| {
                checkbox.child(
                    h_flex()
                        .absolute()
                        .top_0()
                        .left_0()
                        .size(rems(1.))
                        .items_center()
                        .justify_center()
                        .rounded(theme.radius.min(px(4.)))
                        .bg(theme.primary)
                        .when(busy, |mark| mark.opacity(0.5))
                        .child(
                            gpui_component::Icon::new(IconName::Minus)
                                .size_3()
                                .text_color(theme.primary_foreground),
                        ),
                )
            })
    }

    fn render_import_row(
        &self,
        review: &ImportReview,
        index: usize,
        cx: &mut Context<Self>,
    ) -> Div {
        let theme = cx.theme().clone();
        let busy = self.transfer_busy;
        let item = &review.items[index];
        let metadata = &item.item.metadata;
        let (title, kind) = vault_entry_label(metadata);
        let group = ReviewGroup::of(item);
        let selected = review.choices[index] != ImportChoice::Skip;
        let expandable = group == ReviewGroup::Changed && has_comparisons(item);
        let details = review.details.get(&index);
        let subtitle = item_subtitle(item, kind);
        let mark = if group == ReviewGroup::Current {
            gpui_component::Icon::new(IconName::Check)
                .size(rems(1.))
                .text_color(theme.muted_foreground)
                .into_any_element()
        } else {
            Checkbox::new(("choose-import-item", index))
                .checked(selected)
                .accessibility_label(title.clone())
                .disabled(busy)
                .on_click(cx.listener(move |view, selected: &bool, _, cx| {
                    view.choose_import_items(&[index], *selected, cx);
                }))
                .into_any_element()
        };
        let summary = h_flex()
            .id(("import-item", index))
            .flex_1()
            .min_w_0()
            .items_center()
            .gap_2p5()
            .child(personal_icon_tile(
                personal_entry_kind(metadata),
                28. / 16.,
                &theme,
            ))
            .child(
                v_flex()
                    .flex_1()
                    .min_w_0()
                    .child(div().font_semibold().truncate().child(title))
                    .child(
                        div()
                            .text_caption()
                            .text_color(theme.muted_foreground)
                            .truncate()
                            .child(subtitle),
                    ),
            )
            .when(expandable, |summary| {
                summary.child(
                    gpui_component::Icon::new(if details.is_some() {
                        IconName::ChevronUp
                    } else {
                        IconName::ChevronDown
                    })
                    .size(rems(1.))
                    .text_color(theme.muted_foreground),
                )
            })
            .when(group != ReviewGroup::Current && !busy, |summary| {
                let open = details.is_some();
                summary
                    .cursor_pointer()
                    .on_click(cx.listener(move |view, _, _, cx| {
                        if expandable {
                            view.show_import_details(index, (!open).then(Vec::new), cx);
                        } else {
                            view.choose_import_items(&[index], !selected, cx);
                        }
                    }))
            });
        v_flex()
            .w_full()
            .min_w_0()
            .px_0p5()
            .py_2()
            .border_b_1()
            .border_color(theme.border)
            .child(
                h_flex()
                    .w_full()
                    .min_w_0()
                    .items_center()
                    .gap_2p5()
                    .child(mark)
                    .child(summary),
            )
            .when_some(details, |row, details| {
                row.child(self.render_import_details(index, details, cx))
            })
    }

    fn show_import_details(
        &mut self,
        index: usize,
        revealed: Option<Vec<usize>>,
        cx: &mut Context<Self>,
    ) {
        if self.transfer_busy {
            return;
        }
        let Some(review) = &mut self.import_review else {
            return;
        };
        self.transfer_notice = None;
        if let Some(revealed) = revealed {
            let Some(prepared) = &review.prepared else {
                return;
            };
            match prepared.comparisons(index, &revealed) {
                Ok(details) => {
                    review.details.insert(index, details);
                }
                Err(error) => {
                    self.transfer_notice = Some(TransferNotice::Error(error.to_string()));
                }
            }
        } else {
            review.details.remove(&index);
        }
        if let Some(position) = review
            .rows
            .iter()
            .position(|row| matches!(row, ReviewRow::Item(candidate) if *candidate == index))
        {
            review.list.splice(position..position + 1, 1);
        }
        cx.notify();
    }

    fn render_import_details(
        &self,
        index: usize,
        details: &[ImportComparison],
        cx: &mut Context<Self>,
    ) -> Div {
        let theme = cx.theme().clone();
        let shown: Vec<_> = details
            .iter()
            .enumerate()
            .filter(|(_, comparison)| comparison.change != ImportChange::Source)
            .collect();
        let revealed: Vec<_> = shown
            .iter()
            .filter(|(_, row)| {
                (row.current.concealed || row.incoming.concealed)
                    && (row.current.value.is_some() || row.incoming.value.is_some())
            })
            .map(|(position, _)| *position)
            .collect();
        let cell = |background: Hsla, first: bool, last: bool| {
            div()
                .flex_1()
                .min_w_0()
                .px_3()
                .bg(background)
                .when(first, |cell| cell.rounded_t_lg().pt_2().pb_1())
                .when(last, |cell| cell.rounded_b_lg().pb_2())
        };
        let title = |label: &'static str| {
            div()
                .text_caption()
                .font_semibold()
                .text_color(theme.muted_foreground)
                .child(label)
        };
        let mut table = v_flex().w_full().min_w_0().pl_16().pt_2().pb_1().child(
            h_flex()
                .w_full()
                .gap_2p5()
                .child(cell(theme.muted, true, shown.is_empty()).child(title("In vault")))
                .child(cell(theme.secondary, true, shown.is_empty()).child(title("In file"))),
        );
        for (row, &(position, comparison)) in shown.iter().enumerate() {
            let last = row + 1 == shown.len();
            let label = change_label(&comparison.change).to_owned();
            let context =
                comparison.current.context.is_some() || comparison.incoming.context.is_some();
            let concealed = comparison.current.concealed || comparison.incoming.concealed;
            let reveal = (concealed && (comparison.current.filled || comparison.incoming.filled))
                .then(|| {
                    let visible =
                        comparison.current.value.is_some() || comparison.incoming.value.is_some();
                    let mut next = revealed.clone();
                    if visible {
                        next.retain(|value| *value != position);
                    } else {
                        next.push(position);
                    }
                    button(gpui::SharedString::from(format!(
                        "import-value-{index}-{position}"
                    )))
                    .ghost()
                    .xsmall()
                    .icon(if visible {
                        IconName::EyeOff
                    } else {
                        IconName::Eye
                    })
                    .tooltip(if visible { "Hide" } else { "Reveal" })
                    .disabled(self.transfer_busy)
                    .on_click(cx.listener(move |view, _, _, cx| {
                        view.show_import_details(index, Some(next.clone()), cx);
                    }))
                });
            table = table.child(
                h_flex()
                    .w_full()
                    .items_stretch()
                    .gap_2p5()
                    .child(
                        cell(theme.muted, false, last).child(Self::render_import_value(
                            label.clone(),
                            &comparison.current,
                            context,
                            None,
                            &theme,
                        )),
                    )
                    .child(
                        cell(theme.secondary, false, last).child(Self::render_import_value(
                            label,
                            &comparison.incoming,
                            context,
                            reveal,
                            &theme,
                        )),
                    ),
            );
        }
        table
    }

    fn render_import_value(
        label: String,
        value: &ImportValue,
        context: bool,
        reveal: Option<Button>,
        theme: &gpui_component::theme::Theme,
    ) -> Div {
        let text = match &value.value {
            Some(value) => div().child(String::from_utf8_lossy(value.expose()).into_owned()),
            None if value.filled => div().child("••••••••"),
            None => div().text_color(theme.muted_foreground).child("Empty"),
        };
        h_flex()
            .w_full()
            .min_w_0()
            .items_start()
            .gap_3()
            .child(
                h_flex()
                    .w(rems(4.5))
                    .h_6()
                    .flex_none()
                    .text_color(theme.muted_foreground)
                    .child(div().min_w_0().truncate().child(label)),
            )
            .child(
                v_flex()
                    .flex_1()
                    .min_w_0()
                    .py_0p5()
                    .child(text.whitespace_normal().line_clamp(6))
                    .when(context, |cell| {
                        cell.child(
                            div()
                                .text_caption()
                                .truncate()
                                .text_color(theme.muted_foreground)
                                .child(value.context.clone().unwrap_or_default()),
                        )
                    }),
            )
            .children(reveal)
    }

    pub(super) fn render_import_complete(
        restore: bool,
        summary: TransferSummary,
        file_name: Option<gpui::SharedString>,
        cx: &mut Context<Self>,
    ) -> Div {
        let theme = cx.theme().clone();
        let fact = |icon: gpui_component::Icon, label: &'static str, count: usize| {
            (count > 0).then(|| {
                h_flex()
                    .w_full()
                    .h_9()
                    .items_center()
                    .gap_2p5()
                    .px_0p5()
                    .border_b_1()
                    .border_color(theme.border)
                    .child(icon.size(rems(1.)).text_color(theme.muted_foreground))
                    .child(
                        div()
                            .w(rems(8.))
                            .flex_none()
                            .text_color(theme.muted_foreground)
                            .child(label),
                    )
                    .child(items_label(count))
            })
        };
        v_flex()
            .w_full()
            .min_w_0()
            .gap_4()
            .child(Self::render_import_header(
                IconName::CircleCheck,
                if restore {
                    "Restore complete"
                } else {
                    "Import complete"
                },
                file_name,
                vec![
                    button("import-another")
                        .label(if restore {
                            "Restore another backup"
                        } else {
                            "Import another file"
                        })
                        .on_click(cx.listener(|view, _, _, cx| {
                            view.import_complete = None;
                            cx.notify();
                        })),
                    button("import-done")
                        .primary()
                        .label("Show items")
                        .on_click(cx.listener(|view, _, _, cx| {
                            view.show_personal_panel(PersonalPanel::Overview, cx);
                        })),
                ],
                cx,
            ))
            .child(
                v_flex()
                    .w_full()
                    .border_t_1()
                    .border_color(theme.border)
                    .children(fact(IconName::Plus.into(), "Added", summary.added))
                    .children(fact(Glyph::Refresh.into(), "Replaced", summary.replaced))
                    .children(fact(
                        IconName::Minus.into(),
                        "Skipped",
                        summary.skipped + summary.kept_existing,
                    )),
            )
    }
}
