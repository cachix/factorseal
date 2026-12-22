use std::collections::{HashMap, HashSet};

use gpui::{Pixels, ScrollHandle, point};
use gpui_component::progress::ProgressCircle;

use super::item_editor::{Draft, EditStart};
use super::personal_history::{Change, Direction, Step};
use super::totp::{Totp, grouped, unix_now};
use super::*;
use crate::runtime::{ItemVersion, PersonalWriteError};

pub(super) struct ChangeToast {
    pub(super) id: u64,
    pub(super) message: gpui::SharedString,
    pub(super) undo: Option<Direction>,
    pub(super) error: bool,
    pub(super) leaving: bool,
}

#[derive(Default)]
pub(super) struct PersonalDetail {
    item: Option<PersonalSecret>,
    version: Option<ItemVersion>,
    error: Option<String>,
    revealed: HashSet<usize>,
    scroll: ScrollHandle,
    generation: u64,
    inputs: HashMap<usize, gpui::Entity<SecretInputState>>,
    ticker: Option<Task<()>>,
}

impl PersonalDetail {
    pub(super) fn item(&self) -> Option<&PersonalSecret> {
        self.item.as_ref()
    }

    pub(super) fn revealed(&self) -> &HashSet<usize> {
        &self.revealed
    }

    pub(super) fn generation(&self) -> u64 {
        self.generation
    }

    pub(super) fn scroll_handle(&self) -> ScrollHandle {
        self.scroll.clone()
    }

    pub(super) fn clear_error(&mut self) {
        self.error = None;
    }

    pub(super) fn has_value(&self, index: usize) -> bool {
        self.item.as_ref().is_some_and(|item| {
            item.sections
                .iter()
                .flat_map(|section| &section.fields)
                .nth(index)
                .is_some_and(|field| !field_is_empty(field))
        })
    }

    pub(super) fn clear(&mut self) {
        self.inputs.clear();
        self.item = None;
        self.version = None;
        self.error = None;
        self.revealed.clear();
        self.scroll.set_offset(point(px(0.), px(0.)));
        self.ticker = None;
        self.generation = self.generation.wrapping_add(1);
    }
}

pub(super) fn offset_showing(
    offset: Pixels,
    max_offset: Pixels,
    viewport: Bounds<Pixels>,
    target: Bounds<Pixels>,
) -> Pixels {
    let above = viewport.top() - target.top();
    let below = target.bottom() - viewport.bottom();
    let shift = if above > px(0.) {
        above
    } else if below > px(0.) {
        -below.min(-above)
    } else {
        px(0.)
    };
    (offset + shift).clamp(-max_offset, px(0.))
}

fn field_text(field: &PersonalField, revealed: bool) -> String {
    if field.is_concealed() && !revealed {
        "••••••••".into()
    } else {
        field.text().map_or_else(
            || serde_json::to_string_pretty(&field.value).unwrap_or_default(),
            ToOwned::to_owned,
        )
    }
}

pub(super) fn field_is_empty(field: &PersonalField) -> bool {
    field.value.is_null() || field.text().is_some_and(str::is_empty)
}

pub(super) fn is_card_number(kind: PersonalSecretKind, id: &str) -> bool {
    kind == PersonalSecretKind::Card && id == "number"
}

pub(super) fn field_is_secret(item: &PersonalSecret, field: &PersonalField) -> bool {
    field.is_concealed() || is_card_number(item.kind, &field.id)
}

fn item_fields(item: &PersonalSecret) -> impl Iterator<Item = &PersonalField> {
    item.sections.iter().flat_map(|section| &section.fields)
}

fn grouped_card_number(number: &str) -> Zeroizing<String> {
    let mut grouped = Zeroizing::new(String::with_capacity(number.len() * 2));
    for (index, digit) in number.chars().filter(char::is_ascii_digit).enumerate() {
        if index > 0 && index % 4 == 0 {
            grouped.push(' ');
        }
        grouped.push(digit);
    }
    grouped
}

fn masked_card_number(ending: &str) -> String {
    format!("•••• •••• •••• {ending}")
}

pub(super) fn card_number_text(field: &PersonalField, revealed: bool) -> Option<Zeroizing<String>> {
    let ending = field.card_ending()?;
    Some(if revealed {
        grouped_card_number(field.text()?)
    } else {
        Zeroizing::new(masked_card_number(&ending))
    })
}

fn item_subtitle(item: &PersonalSecret) -> Option<String> {
    (item.kind == PersonalSecretKind::Card)
        .then(|| item_fields(item).find_map(PersonalField::card_ending))
        .flatten()
        .map(|ending| format!("Card ending {ending}"))
}

struct JoinedExpiry {
    month: usize,
    year: usize,
    text: String,
}

pub(super) fn short_year(year: &str) -> &str {
    let year = year.trim();
    if year.len() == 4 && year.bytes().all(|byte| byte.is_ascii_digit()) {
        &year[2..]
    } else {
        year
    }
}

fn expiry_text(month: &str, year: &str) -> String {
    format!("{:0>2}/{}", month.trim(), short_year(year))
}

fn joined_expiry(item: &PersonalSecret) -> Option<JoinedExpiry> {
    if item.kind != PersonalSecretKind::Card {
        return None;
    }
    let find = |id: &str| {
        item_fields(item)
            .enumerate()
            .find(|(_, field)| field.id == id && !field_is_empty(field))
            .and_then(|(index, field)| Some((index, field.text()?)))
    };
    let ((month, month_text), (year, year_text)) = (find("expMonth")?, find("expYear")?);
    Some(JoinedExpiry {
        month,
        year,
        text: expiry_text(month_text, year_text),
    })
}

fn is_public_key(item: &PersonalSecret, field: &PersonalField) -> bool {
    item.kind == PersonalSecretKind::SshKey
        && (matches!(field.id.as_str(), "public-key" | "publicKey")
            || field.label.eq_ignore_ascii_case("public key"))
}

fn saved_text(item: &PersonalSecret, index: usize) -> Zeroizing<String> {
    if let Some(expiry) = joined_expiry(item).filter(|expiry| expiry.month == index) {
        return Zeroizing::new(expiry.text);
    }
    Zeroizing::new(match item_fields(item).nth(index) {
        Some(field) => field_text(field, true),
        None => item.notes.clone().unwrap_or_default(),
    })
}

fn saved_input(
    item: &PersonalSecret,
    index: usize,
    field: &PersonalField,
    revealed: bool,
) -> (Zeroizing<String>, bool) {
    match card_number_text(field, revealed) {
        Some(text) => (text, false),
        None => (
            saved_text(item, index),
            field_is_secret(item, field) && !revealed,
        ),
    }
}

fn has_section_groups(item: &PersonalSecret) -> bool {
    item.sections
        .iter()
        .filter(|section| section.fields.iter().any(|field| !field_is_empty(field)))
        .count()
        > 1
}

fn section_heading<'a>(item: &PersonalSecret, section: &'a PersonalSection) -> Option<&'a str> {
    (!section.label.eq_ignore_ascii_case(item.kind.label())).then_some(section.label.as_str())
}

fn has_one_time_code(item: &PersonalSecret) -> bool {
    item.sections
        .iter()
        .flat_map(|section| &section.fields)
        .filter(|field| field.field_type == PersonalFieldType::Totp)
        .filter_map(PersonalField::text)
        .any(|value| Totp::parse(value).is_some())
}

/// Display the same prefix as the site's `WebAuthn` credential ID. All actions
/// still use the full ID, even when two credentials share an account.
#[cfg(not(target_family = "wasm"))]
fn passkey_label(id: &[u8; 32]) -> String {
    format!(
        "Passkey {}…",
        base64::Engine::encode(&base64::engine::general_purpose::URL_SAFE_NO_PAD, &id[..6])
    )
}

#[cfg(not(target_family = "wasm"))]
pub(super) fn passkey_choice(id: &[u8; 32], account: &str) -> String {
    let label = passkey_label(id);
    if account.is_empty() {
        label
    } else {
        format!("{account} · {label}")
    }
}

fn modified_text(updated_at: u64, zone: &jiff::tz::TimeZone) -> Option<String> {
    let seconds = i64::try_from(updated_at)
        .ok()
        .filter(|seconds| *seconds > 0)?;
    let timestamp = jiff::Timestamp::from_second(seconds).ok()?;
    Some(format!(
        "Modified {}",
        timestamp.to_zoned(zone.clone()).strftime("%-d %B %Y")
    ))
}

pub(super) const CONTENT_WIDTH: gpui::Rems = rems(48.);
const OPEN_PATIENCE: std::time::Duration = std::time::Duration::from_millis(150);
const PERSONAL_TOAST_LIFETIME: std::time::Duration = std::time::Duration::from_secs(5);
pub(super) const ITEM_CHANGED: &str =
    "This item changed somewhere else, so your change was not saved.";

pub(super) fn copied_item(item: &PersonalSecret) -> Result<PersonalSecret, String> {
    let encoded = item.encode().map_err(|error| error.to_string())?;
    PersonalSecret::decode_current(&encoded).map_err(|error| error.to_string())
}

fn favorite_item(item: &PersonalSecret, favorite: bool) -> Result<PersonalSecret, String> {
    let mut updated = copied_item(item)?;
    updated.favorite = favorite;
    Ok(updated)
}

#[derive(Debug, PartialEq)]
enum Reopen<'a> {
    Item(&'a factorseal::VaultEntryMetadata),
    List,
    Stay,
}

fn reopen_after<'a>(
    direction: Direction,
    id: &str,
    open: bool,
    entries: &'a [factorseal::VaultEntryMetadata],
) -> Reopen<'a> {
    let restored = entries
        .iter()
        .find(|entry| personal_item_id(entry) == Some(id))
        .filter(|_| direction == Direction::Undo);
    match restored {
        Some(entry) => Reopen::Item(entry),
        None if open => Reopen::List,
        None => Reopen::Stay,
    }
}

impl DesktopView {
    pub(super) fn open_personal_entry(
        &mut self,
        entry: factorseal::VaultEntryMetadata,
        cx: &mut Context<Self>,
    ) {
        let showing = self.personal_detail.item.is_some()
            && matches!(
                &self.selected_vault_item,
                Some(VaultSelection::Entry(current)) if current.address == entry.address
            );
        if showing {
            self.selected_vault_item = Some(VaultSelection::Entry(Box::new(entry.clone())));
            self.remember_page(cx);
            self.load_personal_item(entry, cx);
            cx.notify();
            return;
        }
        let Snapshot::Unsealed { metadata, .. } = &self.snapshot else {
            return;
        };
        let metadata = metadata.clone();
        self.follow_opened_entry(&entry.address, cx);
        self.opening = self.opening.wrapping_add(1);
        let ticket = self.opening;
        let runtime = Arc::clone(&self.runtime);
        let read_entry = entry.clone();
        cx.spawn(async move |view, cx| {
            let mut read = crate::platform::unblock(move || {
                runtime.read_personal_item(&metadata, &read_entry)
            });
            let early = futures_lite::future::or(async { Some((&mut read).await) }, async {
                cx.background_executor().timer(OPEN_PATIENCE).await;
                None
            })
            .await;
            let landed = early.is_some();
            let opened = view.update(cx, |view, cx| {
                (view.opening == ticket && view.is_unsealed()).then(|| {
                    view.show_vault_item(VaultSelection::Entry(Box::new(entry)), cx);
                    if let Some(result) = early {
                        view.land_personal_item(result, cx);
                    }
                    view.personal_detail.generation
                })
            });
            let (Ok(Some(generation)), false) = (opened, landed) else {
                return;
            };
            let result = read.await;
            let _ = view.update(cx, |view, cx| {
                if view.personal_detail.generation == generation && view.is_unsealed() {
                    view.land_personal_item(result, cx);
                }
            });
        })
        .detach();
    }

    pub(super) fn open_saved_personal_item(
        &mut self,
        entry: factorseal::VaultEntryMetadata,
        item: PersonalSecret,
        version: ItemVersion,
        cx: &mut Context<Self>,
    ) {
        self.show_vault_item(VaultSelection::Entry(Box::new(entry)), cx);
        self.land_personal_item(Ok((item, version)), cx);
    }

    pub(super) fn load_personal_item(
        &mut self,
        entry: factorseal::VaultEntryMetadata,
        cx: &mut Context<Self>,
    ) {
        let Snapshot::Unsealed { metadata, .. } = &self.snapshot else {
            return;
        };
        let metadata = metadata.clone();
        self.follow_opened_entry(&entry.address, cx);
        let runtime = Arc::clone(&self.runtime);
        let generation = self.personal_detail.generation;
        cx.spawn(async move |view, cx| {
            let result =
                crate::platform::unblock(move || runtime.read_personal_item(&metadata, &entry))
                    .await;
            let _ = view.update(cx, |view, cx| {
                // Navigation or sealing invalidates an in-flight read.
                if view.personal_detail.generation == generation && view.is_unsealed() {
                    view.land_personal_item(result, cx);
                }
            });
        })
        .detach();
    }

    fn land_personal_item(
        &mut self,
        result: Result<(PersonalSecret, ItemVersion), String>,
        cx: &mut Context<Self>,
    ) {
        match result {
            Ok((item, version)) => {
                self.personal_detail.inputs.clear();
                self.initialize_personal_inputs(&item, cx);
                self.personal_detail.item = Some(item);
                self.personal_detail.version = Some(version);
                self.update_personal_ticker(cx);
            }
            Err(error) => self.personal_detail.error = Some(error),
        }
        cx.notify();
    }

    pub(super) fn update_personal_ticker(&mut self, cx: &mut Context<Self>) {
        let ticking = self
            .personal_detail
            .item
            .as_ref()
            .is_some_and(has_one_time_code)
            || self.editor_has_code(cx);
        if !ticking {
            self.personal_detail.ticker = None;
            return;
        }
        if self.personal_detail.ticker.is_some() {
            return;
        }
        let generation = self.personal_detail.generation;
        self.personal_detail.ticker = Some(cx.spawn(async move |view, cx| {
            loop {
                cx.background_executor()
                    .timer(std::time::Duration::from_secs(1))
                    .await;
                let ticking = view.update(cx, |view, cx| {
                    let current = view.personal_detail.generation == generation;
                    if current {
                        cx.notify();
                    }
                    current
                });
                if !matches!(ticking, Ok(true)) {
                    break;
                }
            }
        }));
    }

    pub(super) fn render_personal_item(
        &self,
        entry: &factorseal::VaultEntryMetadata,
        cx: &mut Context<Self>,
    ) -> Div {
        let scroll = &self.personal_detail.scroll;
        div()
            .size_full()
            .relative()
            .child(
                div()
                    .id("personal-item-scroll")
                    .size_full()
                    .flex()
                    .flex_col()
                    .overflow_y_scroll()
                    .track_scroll(scroll)
                    .child(
                        self.render_personal_item_content(entry, cx)
                            .id(entry_element_id("personal-item", entry))
                            .flex_none(),
                    ),
            )
            .vertical_scrollbar(scroll)
    }

    pub(super) fn render_new_item_page(&self, cx: &mut Context<Self>) -> Div {
        let scroll = &self.personal_detail.scroll;
        div()
            .size_full()
            .relative()
            .child(
                div()
                    .id("personal-new-item-scroll")
                    .size_full()
                    .flex()
                    .flex_col()
                    .overflow_y_scroll()
                    .track_scroll(scroll)
                    .child(self.render_new_item(cx).flex_none()),
            )
            .vertical_scrollbar(scroll)
    }

    #[allow(clippy::too_many_lines)]
    fn render_personal_item_content(
        &self,
        entry: &factorseal::VaultEntryMetadata,
        cx: &mut Context<Self>,
    ) -> Div {
        let theme = cx.theme().clone();
        let (title, kind) = vault_entry_label(entry);
        let kind = self
            .personal_detail
            .item
            .as_ref()
            .and_then(item_subtitle)
            .unwrap_or(kind);
        let editing = self.editing_item();
        let actions = if editing {
            Self::render_editor_buttons(cx)
        } else {
            item_editor::item_actions().when(self.personal_detail.item.is_some(), |actions| {
                actions.child(
                    h_flex()
                        .items_center()
                        .rounded_md()
                        .bg(cx.theme().secondary)
                        .child(
                            button("edit-personal-item")
                                .ghost()
                                .icon(Glyph::Pencil)
                                .label("Edit")
                                .on_click(cx.listener(|view, _, window, cx| {
                                    view.begin_edit(EditStart::Top, window, cx);
                                })),
                        )
                        .child(
                            div()
                                .flex_none()
                                .w_px()
                                .h_4()
                                .bg(cx.theme().foreground.opacity(0.16)),
                        )
                        .child(Self::render_personal_more(cx)),
                )
            })
        };
        let mut panel = v_flex()
            .w_full()
            .max_w(CONTENT_WIDTH)
            .mx_auto()
            .gap_6()
            .p_6()
            .child(
                item_editor::item_header()
                    .child(personal_entry_icon(
                        entry,
                        self.website_icons.icon(entry),
                        None,
                        56. / 16.,
                        &theme,
                    ))
                    .child(
                        item_editor::item_title()
                            .child(
                                h_flex()
                                    .min_w_0()
                                    .items_center()
                                    .gap_1()
                                    .map(|row| {
                                        if editing {
                                            row.child(self.render_editor_title(cx))
                                        } else {
                                            row.child(
                                                div()
                                                    .min_w_0()
                                                    .text_title()
                                                    .h(item_editor::TITLE_LINE)
                                                    .line_height(item_editor::TITLE_LINE)
                                                    .font_semibold()
                                                    .truncate()
                                                    .child(title),
                                            )
                                        }
                                    })
                                    .when_some(
                                        self.personal_detail.item.as_ref().filter(|_| !editing),
                                        |row, item| {
                                            row.child(
                                                button("toggle-personal-favorite")
                                                    .ghost()
                                                    .flex_none()
                                                    .icon(if item.favorite {
                                                        IconName::StarFill
                                                    } else {
                                                        IconName::Star
                                                    })
                                                    .tooltip(if item.favorite {
                                                        "Remove from favorites"
                                                    } else {
                                                        "Add to favorites"
                                                    })
                                                    .on_click(cx.listener(|view, _, _, cx| {
                                                        view.toggle_personal_favorite(cx);
                                                    })),
                                            )
                                        },
                                    ),
                            )
                            .child(
                                div()
                                    .text_body()
                                    .text_color(theme.muted_foreground)
                                    .child(kind),
                            ),
                    )
                    .child(actions),
            );
        if let Some(error) = &self.personal_detail.error {
            panel = panel.child(error_banner(error.clone(), theme.danger));
        }
        let Some(item) = &self.personal_detail.item else {
            if self.personal_detail.error.is_some() {
                return panel;
            }
            return panel.child(
                h_flex()
                    .gap_2()
                    .child(Spinner::new().small())
                    .child("Loading item…"),
            );
        };
        if editing {
            return panel.child(self.render_item_editor(cx));
        }
        let saved = Draft::from_item(item, |_| ());
        if item.kind == PersonalSecretKind::Card {
            panel = panel.child(self.render_payment_card(&saved, cx));
        }
        let grouped = has_section_groups(item);
        let expiry = joined_expiry(item);
        let mut fields = v_flex().w_full().gap_4();
        let mut index = 0;
        for section in &item.sections {
            let mut rows = Vec::new();
            for field in &section.fields {
                let label = match &expiry {
                    Some(expiry) if expiry.month == index => Some("Expiry date"),
                    Some(expiry) if expiry.year == index => None,
                    _ => Some(field.label.as_str()),
                };
                if let Some(label) = label.filter(|_| !field_is_empty(field)) {
                    rows.push(self.render_personal_value(index, label, Some(field), cx));
                }
                index += 1;
            }
            if !rows.is_empty() {
                let heading = section_heading(item, section)
                    .filter(|_| grouped)
                    .map(|heading| heading.to_owned().into());
                fields = fields.child(item_editor::field_group(heading, rows, cx));
            }
        }
        let retained = factorseal::transfer::unusable_data(item);
        let mut trailing = Vec::new();
        #[cfg(not(target_family = "wasm"))]
        if item.passkey_sites().next().is_some() {
            let passkeys =
                item.website_passkeys()
                    .enumerate()
                    .map(|(index, (site, id, account))| {
                        let rp_id = site.to_owned();
                        let label = account.map_or_else(
                            || site.to_owned(),
                            |account| format!("{account} · {site}"),
                        );
                        h_flex()
                            .w_full()
                            .justify_between()
                            .px_3()
                            .py_2()
                            .child(
                                v_flex().child(passkey_label(&id)).child(
                                    div()
                                        .text_caption()
                                        .text_color(theme.muted_foreground)
                                        .child(label),
                                ),
                            )
                            .child(button(("remove-passkey", index)).label("Remove").on_click(
                                cx.listener(move |view, _, window, cx| {
                                    view.confirm_remove_passkey(rp_id.clone(), id, window, cx);
                                }),
                            ))
                            .into_any_element()
                    });
            fields = fields.child(item_editor::field_group(None, passkeys, cx));
        }
        if item.notes.as_deref().is_some_and(|notes| !notes.is_empty()) {
            trailing.push(self.render_personal_value(index, "Notes", None, cx));
        }
        if !retained.is_empty() {
            trailing.push(import_review::render_kept_data(&retained, cx));
        }
        if !trailing.is_empty() {
            fields = fields.child(item_editor::field_group(None, trailing, cx));
        }
        panel = panel.child(
            fields.child(
                h_flex()
                    .w_full()
                    .items_center()
                    .justify_between()
                    .gap_2()
                    .child(Self::render_editor_add_field(saved.addable(), cx))
                    .children(self.render_copy_status(cx)),
            ),
        );
        if let Some(recent) = self.render_recent_access(entry, cx) {
            panel = panel.child(recent);
        }
        if let Some(modified) = entry
            .updated_at
            .and_then(|updated_at| modified_text(updated_at, &jiff::tz::TimeZone::system()))
        {
            panel = panel.child(
                div()
                    .text_caption()
                    .text_color(theme.muted_foreground)
                    .child(modified),
            );
        }
        panel
    }

    fn initialize_personal_inputs(&mut self, item: &PersonalSecret, cx: &mut Context<Self>) {
        let mut index = 0;
        for field in item_fields(item) {
            let revealed = self.personal_detail.revealed.contains(&index);
            let (value, masked) = saved_input(item, index, field, revealed);
            self.add_personal_input(index, &value, masked, value.contains('\n'), cx);
            index += 1;
        }
        let masked = !self.personal_detail.revealed.contains(&index);
        self.add_personal_input(
            index,
            item.notes.as_deref().unwrap_or_default(),
            masked,
            true,
            cx,
        );
    }

    fn add_personal_input(
        &mut self,
        index: usize,
        value: &str,
        masked: bool,
        wrap: bool,
        cx: &mut Context<Self>,
    ) {
        let input = cx.new(|cx| {
            let input = SecretInputState::read_only(cx).masked(masked);
            let mut input = if wrap { input } else { input.single_line() };
            input.replace(value, cx);
            input
        });
        self.personal_detail.inputs.insert(index, input);
    }

    fn saved_personal_value(&self, index: usize) -> Option<Zeroizing<String>> {
        self.personal_detail
            .item
            .as_ref()
            .map(|item| saved_text(item, index))
    }

    pub(super) fn apply_personal_contents(
        &mut self,
        updated_contents: VaultContents,
        cx: &mut Context<Self>,
    ) {
        if let Some(entry) = updated_contents
            .entries
            .iter()
            .find(|entry| is_selected_entry(self.selected_vault_item.as_ref(), entry))
        {
            self.selected_vault_item = Some(VaultSelection::Entry(Box::new(entry.clone())));
        }
        if let Snapshot::Unsealed {
            contents,
            contents_error,
            ..
        } = &mut self.snapshot
        {
            *contents = updated_contents;
            *contents_error = None;
        }
        self.refresh_website_icons(cx);
    }

    pub(super) fn save_personal_item(
        &mut self,
        updated: PersonalSecret,
        cx: &mut Context<Self>,
    ) -> Result<(), PersonalWriteError> {
        let (version, contents) = self
            .runtime
            .put_personal_secret(&updated, self.personal_detail.version)?;
        self.apply_personal_contents(contents, cx);
        if let Some(previous) = self.personal_detail.item.replace(updated) {
            self.personal_history.record(Change::Edit {
                item: previous,
                version,
            });
        }
        self.personal_detail.version = Some(version);
        Ok(())
    }

    fn show_changed_item(&mut self, contents: VaultContents, cx: &mut Context<Self>) {
        self.apply_personal_contents(contents, cx);
        self.personal_history.clear();
        if let Some(VaultSelection::Entry(entry)) = self.selected_vault_item.clone()
            && is_personal_secret(&entry)
        {
            let exists = self.unsealed_contents().is_some_and(|contents| {
                contents
                    .entries
                    .iter()
                    .any(|current| current.address == entry.address)
            });
            if exists {
                self.select_vault_item(VaultSelection::Entry(entry), cx);
            } else {
                self.clear_personal_detail();
                self.show_personal_panel(PersonalPanel::Overview, cx);
            }
        }
        self.show_toast(ITEM_CHANGED, None, true, cx);
    }

    pub(super) fn reset_personal_inputs(&mut self, cx: &mut Context<Self>) {
        self.personal_detail.inputs.clear();
        self.personal_detail.revealed.clear();
        if let Some(item) = self.personal_detail.item.take() {
            self.initialize_personal_inputs(&item, cx);
            self.personal_detail.item = Some(item);
        }
        self.update_personal_ticker(cx);
        cx.notify();
    }

    #[cfg(not(target_family = "wasm"))]
    fn confirm_remove_passkey(
        &mut self,
        rp_id: String,
        credential_id: [u8; 32],
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let Some(item) = &self.personal_detail.item else {
            return;
        };
        let item_id = item.id.clone();
        let version = self.personal_detail.version;
        let view = cx.weak_entity();
        let overlay = Rc::clone(&self.shortcuts.overlay);
        overlay.set(true);
        window.open_dialog(cx, move |dialog, _, _| {
            let view = view.clone();
            let overlay = Rc::clone(&overlay);
            let rp_id = rp_id.clone();
            let item_id = item_id.clone();
            dialog
                .on_close(move |_, _, _| overlay.set(false))
                .title(format!("Remove passkey for {rp_id}?"))
                .width(px(420.))
                .child(div().text_body().child(format!("FactorSeal will remove {} from the vault. The removal syncs to paired devices.", passkey_label(&credential_id))))
                .footer(DialogFooter::new()
                    .child(button("cancel-remove-passkey").label("Cancel").on_click(|_, window, cx| {
                        window.dispatch_action(Box::new(CancelDialog), cx);
                    }))
                    .child(button("confirm-remove-passkey").danger().label("Remove").on_click(|_, window, cx| {
                        window.dispatch_action(Box::new(ConfirmDialog { secondary: false }), cx);
                    })))
                .on_ok(move |_, _, cx| {
                    let _ = view.update(cx, |view, cx| {
                        view.remove_passkey(&item_id, version, rp_id.clone(), credential_id, cx);
                    });
                    true
                })
        });
    }

    #[cfg(not(target_family = "wasm"))]
    fn remove_passkey(
        &mut self,
        item_id: &str,
        version: Option<ItemVersion>,
        rp_id: String,
        credential_id: [u8; 32],
        cx: &mut Context<Self>,
    ) {
        if !self.is_unsealed()
            || self
                .personal_detail
                .item
                .as_ref()
                .is_none_or(|item| item.id != item_id)
        {
            return;
        }
        match self
            .runtime
            .remove_personal_passkey(item_id, version, rp_id, credential_id)
        {
            Ok(contents) => {
                self.apply_personal_contents(contents, cx);
                self.personal_history.clear();
                if let Some(VaultSelection::Entry(entry)) = self.selected_vault_item.clone() {
                    self.load_personal_item(*entry, cx);
                }
                self.show_toast("Passkey removed", None, false, cx);
            }
            Err(PersonalWriteError::Changed(contents)) => self.show_changed_item(*contents, cx),
            Err(PersonalWriteError::Failed(error)) => {
                self.personal_detail.error = Some(format!("Could not remove the passkey: {error}"));
                cx.notify();
            }
        }
    }

    fn confirm_delete_personal_item(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some(item) = &self.personal_detail.item else {
            return;
        };
        let title = format!("Delete {}?", item.title);
        let description = if item.passkey_sites().next().is_some() {
            "Deleting this login also removes its saved passkeys."
        } else {
            "You can undo this right after."
        };
        let view = cx.weak_entity();
        let overlay = Rc::clone(&self.shortcuts.overlay);
        overlay.set(true);
        window.open_dialog(cx, move |dialog, window, _| {
            let view = view.clone();
            let overlay = Rc::clone(&overlay);
            dialog
                .on_close(move |_, _, _| overlay.set(false))
                .title(title.clone())
                .width(window.rem_size() * 28.)
                .close_button(false)
                .child(div().text_body().child(description))
                .footer(
                    DialogFooter::new()
                        .flex_wrap()
                        .items_center()
                        .child(
                            button("cancel-delete-personal-item")
                                .icon(IconName::Close)
                                .label("Cancel")
                                .on_click(|_, window, cx| {
                                    window.dispatch_action(Box::new(CancelDialog), cx);
                                }),
                        )
                        .child(
                            button("confirm-delete-personal-item")
                                .danger()
                                .icon(Glyph::Trash)
                                .label("Delete")
                                .on_click(|_, window, cx| {
                                    window.dispatch_action(
                                        Box::new(ConfirmDialog { secondary: false }),
                                        cx,
                                    );
                                }),
                        ),
                )
                .on_ok(move |_, _, cx| {
                    let _ = view.update(cx, DesktopView::delete_personal_item);
                    true
                })
        });
    }

    fn delete_personal_item(&mut self, cx: &mut Context<Self>) {
        if !matches!(self.snapshot, Snapshot::Unsealed { .. }) || self.item_editor.is_some() {
            return;
        }
        let Some(item) = &self.personal_detail.item else {
            return;
        };
        match self
            .runtime
            .delete_personal_secret(&item.id, self.personal_detail.version)
        {
            Ok(updated_contents) => {
                let item = self.personal_detail.item.take();
                self.apply_personal_contents(updated_contents, cx);
                self.show_personal_panel(PersonalPanel::Overview, cx);
                if let Some(item) = item {
                    if item.passkey_sites().next().is_some() {
                        self.personal_history.clear();
                        self.show_toast("Item deleted", None, false, cx);
                    } else {
                        self.personal_history.record(Change::Delete {
                            item,
                            version: None,
                        });
                        self.show_toast("Item deleted", Some(Direction::Undo), false, cx);
                    }
                }
            }
            Err(PersonalWriteError::Changed(contents)) => self.show_changed_item(*contents, cx),
            Err(PersonalWriteError::Failed(error)) => {
                self.personal_detail.error = Some(format!("Could not delete the item: {error}"));
                cx.notify();
            }
        }
    }

    pub(super) fn step_personal_history(&mut self, direction: Direction, cx: &mut Context<Self>) {
        if self.settings_open
            || !matches!(self.snapshot, Snapshot::Unsealed { .. })
            || self.item_editor.is_some()
        {
            return;
        }
        let Some(change) = self.personal_history.take(direction) else {
            return;
        };
        if let Change::Edit { item, .. } = &change
            && self
                .personal_detail
                .item
                .as_ref()
                .is_none_or(|open| open.id != item.id)
        {
            self.personal_history.clear();
            self.change_toast = None;
            cx.notify();
            return;
        }
        let result = match change.step(direction) {
            Step::Put(item) => self
                .runtime
                .put_personal_secret(item, change.version())
                .map(|(version, contents)| (Some(version), contents)),
            Step::Remove(id) => self
                .runtime
                .delete_personal_secret(id, change.version())
                .map(|contents| (None, contents)),
        };
        let (version, updated_contents) = match result {
            Ok(result) => result,
            Err(PersonalWriteError::Changed(contents)) => {
                self.show_changed_item(*contents, cx);
                return;
            }
            Err(PersonalWriteError::Failed(error)) => {
                self.personal_history.keep(direction, change);
                let message = match direction {
                    Direction::Undo => format!("Could not undo: {error}"),
                    Direction::Redo => format!("Could not redo: {error}"),
                };
                self.show_toast(message, None, true, cx);
                return;
            }
        };
        self.apply_personal_contents(updated_contents, cx);
        let message = match (direction, &change) {
            (Direction::Undo, _) => "Change undone",
            (Direction::Redo, Change::Edit { .. }) => "Saved",
            (Direction::Redo, Change::Delete { .. }) => "Item deleted",
        };
        match change {
            Change::Edit { item, .. } => {
                if let (Some(current), Some(version)) =
                    (self.personal_detail.item.replace(item), version)
                {
                    self.personal_history.applied(
                        direction,
                        Change::Edit {
                            item: current,
                            version,
                        },
                    );
                }
                self.personal_detail.version = version;
                self.reset_personal_inputs(cx);
            }
            Change::Delete { item, .. } => {
                let restored =
                    version.and_then(|version| Some((copied_item(&item).ok()?, version)));
                self.follow_restored_item(&item.id, direction, restored, cx);
                self.personal_history
                    .applied(direction, Change::Delete { item, version });
            }
        }
        self.show_toast(message, Some(direction.opposite()), false, cx);
        cx.notify();
    }

    fn follow_restored_item(
        &mut self,
        id: &str,
        direction: Direction,
        restored: Option<(PersonalSecret, ItemVersion)>,
        cx: &mut Context<Self>,
    ) {
        let open = matches!(&self.selected_vault_item, Some(VaultSelection::Entry(entry))
            if personal_item_id(entry) == Some(id));
        let entries = self
            .unsealed_contents()
            .map_or(&[][..], |contents| &contents.entries[..]);
        let target = match reopen_after(direction, id, open, entries) {
            Reopen::Item(entry) => Some(VaultSelection::Entry(Box::new(entry.clone()))),
            Reopen::List => Some(VaultSelection::PersonalSecrets),
            Reopen::Stay => None,
        };
        let history = std::mem::take(&mut self.personal_history);
        match target {
            Some(VaultSelection::PersonalSecrets) => {
                self.show_personal_panel(PersonalPanel::Overview, cx);
            }
            Some(VaultSelection::Entry(entry)) if let Some((item, version)) = restored => {
                self.open_saved_personal_item(*entry, item, version, cx);
            }
            Some(selection) => self.select_vault_item(selection, cx),
            None => {}
        }
        self.personal_history = history;
    }

    pub(super) fn show_toast(
        &mut self,
        message: impl Into<gpui::SharedString>,
        undo: Option<Direction>,
        error: bool,
        cx: &mut Context<Self>,
    ) {
        self.personal_toast = self.personal_toast.wrapping_add(1);
        let id = self.personal_toast;
        self.change_toast = Some(ChangeToast {
            id,
            message: message.into(),
            undo,
            error,
            leaving: false,
        });
        cx.spawn(async move |view, cx| {
            cx.background_executor()
                .timer(PERSONAL_TOAST_LIFETIME)
                .await;
            let _ = view.update(cx, |view, cx| view.dismiss_change_toast(id, cx));
        })
        .detach();
        cx.notify();
    }

    pub(super) fn copy_saved_personal_field(&mut self, index: usize, cx: &mut Context<Self>) {
        let Some(value) = self.saved_personal_value(index) else {
            return;
        };
        self.copy_personal_value(
            value.to_string(),
            personal_actions::CopiedField::Saved(index),
            cx,
        );
    }

    fn toggle_personal_favorite(&mut self, cx: &mut Context<Self>) {
        if !matches!(self.snapshot, Snapshot::Unsealed { .. }) || self.item_editor.is_some() {
            return;
        }
        let Some(item) = &self.personal_detail.item else {
            return;
        };
        let result = favorite_item(item, !item.favorite)
            .map_err(PersonalWriteError::from)
            .and_then(|updated| self.save_personal_item(updated, cx));
        match result {
            Ok(()) => {
                self.personal_detail.error = None;
                self.change_toast = None;
            }
            Err(PersonalWriteError::Changed(contents)) => self.show_changed_item(*contents, cx),
            Err(PersonalWriteError::Failed(error)) => {
                self.personal_detail.error = Some(format!("Not saved: {error}"));
            }
        }
        cx.notify();
    }

    fn copy_personal_code(&mut self, index: usize, cx: &mut Context<Self>) {
        let Some(value) = self.saved_personal_value(index) else {
            return;
        };
        let Some(totp) = Totp::parse(&value) else {
            return;
        };
        let code = totp.code(unix_now()).to_string();
        self.copy_personal_value(code, personal_actions::CopiedField::Saved(index), cx);
    }

    fn toggle_personal_reveal(&mut self, index: usize, cx: &mut Context<Self>) {
        if !self.personal_detail.revealed.remove(&index) {
            self.personal_detail.revealed.insert(index);
        }
        let masked = !self.personal_detail.revealed.contains(&index);
        let card_number = self
            .personal_detail
            .item
            .as_ref()
            .and_then(|item| item_fields(item).nth(index))
            .and_then(|field| card_number_text(field, !masked));
        if let Some(input) = self.personal_detail.inputs.get(&index) {
            input.update(cx, |input, cx| match &card_number {
                Some(text) => input.replace(text, cx),
                None => input.set_masked(masked, cx),
            });
        }
        cx.notify();
    }

    pub(super) fn render_personal_code(index: usize, totp: &Totp, cx: &mut Context<Self>) -> Div {
        let theme = cx.theme();
        let now = unix_now();
        let remaining = totp.remaining(now);
        #[allow(clippy::cast_precision_loss)]
        let progress = remaining as f32 / totp.period() as f32 * 100.;
        h_flex()
            .h_8()
            .px_3()
            .gap_3()
            .items_center()
            .child(
                div()
                    .text_heading()
                    .font_semibold()
                    .font_family(theme.mono_font_family.clone())
                    .child(grouped(&totp.code(now))),
            )
            .child(
                ProgressCircle::new(("personal-code-countdown", index))
                    .with_size(Size::Large)
                    .color(if remaining <= 5 {
                        theme.danger
                    } else {
                        theme.muted_foreground
                    })
                    .value(progress),
            )
            .child(
                div()
                    .text_body()
                    .text_color(theme.muted_foreground)
                    .child(remaining.to_string()),
            )
    }

    pub(super) fn render_personal_strength(
        strength: factorseal::personal::generator::Strength,
        cx: &mut Context<Self>,
    ) -> Div {
        div()
            .px_3()
            .max_w(rems(240. / 16.))
            .child(generator::strength_meter(strength, cx))
    }

    fn render_personal_value(
        &self,
        index: usize,
        label: &str,
        field: Option<&PersonalField>,
        cx: &mut Context<Self>,
    ) -> gpui::AnyElement {
        let Some(input) = self.personal_detail.inputs.get(&index) else {
            return div().into_any_element();
        };
        let value = self.saved_personal_value(index).unwrap_or_default();
        let field_type = field.map(|field| &field.field_type);
        let website = (field_type == Some(&PersonalFieldType::Url))
            .then(|| factorseal::personal::website::url(&value))
            .flatten();
        let totp = (field_type == Some(&PersonalFieldType::Totp))
            .then(|| Totp::parse(&value))
            .flatten();
        let code = totp
            .as_ref()
            .map(|totp| Self::render_personal_code(index, totp, cx));
        let show_input = code.is_none();
        let public_key = field
            .zip(self.personal_detail.item.as_ref())
            .is_some_and(|(field, item)| is_public_key(item, field));
        let copy_public_key =
            (public_key && !value.is_empty()).then(|| self.render_copy_public_key(index, cx));
        let actions = PersonalActions {
            secret: self
                .personal_detail
                .item()
                .zip(field)
                .is_none_or(|(item, field)| field_is_secret(item, field)),
            empty: value.is_empty(),
            has_code: totp.is_some(),
            public_key,
            website,
        };
        let muted = cx.theme().muted_foreground;
        let icon = field.map_or_else(
            || IconName::File.into(),
            |field| personal_field_icon(&field.id, &field.field_type),
        );
        let edit_on_double_click =
            cx.listener(move |view, event: &gpui::MouseDownEvent, window, cx| {
                if event.click_count == 2 {
                    window.prevent_default();
                    cx.stop_propagation();
                    view.begin_edit(EditStart::Field(index), window, cx);
                }
            });
        item_editor::field_row(("personal-field", index), false, cx)
            .on_mouse_down(gpui::MouseButton::Left, edit_on_double_click)
            .child(item_editor::field_label(
                icon.size(rems(1.)).text_color(muted),
                div().min_w_0().truncate().child(label.to_owned()),
                muted,
            ))
            .child(
                item_editor::field_body()
                    .child(
                        item_editor::field_value()
                            .children(code)
                            .when(show_input, |value| value.child(input.clone()))
                            .when_some(copy_public_key, |value, copy| {
                                value.child(h_flex().px_3().pb_1().child(copy))
                            }),
                    )
                    .child(self.render_personal_actions(index, label, actions, cx)),
            )
            .children(self.render_copy_countdown(personal_actions::CopiedField::Saved(index), cx))
            .into_any_element()
    }

    fn render_copy_public_key(&self, index: usize, cx: &mut Context<Self>) -> Button {
        let copied = self.confirmed_copy(personal_actions::CopiedField::Saved(index));
        button(("copy-public-key", index))
            .small()
            .icon(if copied.is_some() {
                IconName::Check
            } else {
                IconName::Copy
            })
            .label("Copy public key")
            .on_click(cx.listener(move |view, _, _, cx| {
                view.copy_saved_personal_field(index, cx);
            }))
    }

    fn render_personal_more(cx: &mut Context<Self>) -> impl IntoElement {
        let view = cx.entity().downgrade();
        button("personal-item-more")
            .ghost()
            .icon(IconName::Ellipsis)
            .tooltip("More actions")
            .dropdown_menu(move |menu, _, _| {
                let view = view.clone();
                menu.item(PopupMenuItem::new("Delete").icon(Glyph::Trash).on_click(
                    move |_, window, cx| {
                        let _ = view.update(cx, |view, cx| {
                            view.confirm_delete_personal_item(window, cx);
                        });
                    },
                ))
            })
    }

    fn render_personal_actions(
        &self,
        index: usize,
        label: &str,
        actions: PersonalActions,
        cx: &mut Context<Self>,
    ) -> Div {
        let copied = self.confirmed_copy(personal_actions::CopiedField::Saved(index));
        let revealed = self.personal_detail.revealed.contains(&index);
        let PersonalActions {
            secret,
            empty,
            has_code,
            public_key,
            website,
        } = actions;
        let action = |id: &'static str, title: String| {
            button((id, index))
                .ghost()
                .size_8()
                .p_0()
                .text_color(cx.theme().muted_foreground)
                .accessibility_label(title.clone())
                .tooltip(title)
        };
        item_editor::field_actions()
            .when_some(website, |row, url| {
                row.child(
                    action("open-personal-link", "Open website".into())
                        .icon(IconName::ExternalLink)
                        .on_click(move |_, _, cx| cx.open_url(&url)),
                )
            })
            .when(secret && !empty && !has_code, |row| {
                let (icon, verb) = if revealed {
                    (IconName::EyeOff, "Hide")
                } else {
                    (IconName::Eye, "Reveal")
                };
                row.child(
                    action("reveal-personal-field", format!("{verb} {label}"))
                        .icon(icon)
                        .on_click(cx.listener(move |view, _, _, cx| {
                            view.toggle_personal_reveal(index, cx);
                        })),
                )
            })
            .when(!empty && !public_key, |row| {
                let title = if copied.is_some() {
                    format!("Copied {label}")
                } else {
                    format!("Copy {label}")
                };
                let copy = action("copy-personal-field", title.clone());
                let copy = match copied {
                    Some(copy_id) => {
                        copy.child(crate::motion::copy_check(copy_id, cx.theme().success))
                    }
                    None => self.copy_button_hint(copy.icon(IconName::Copy), index, title),
                };
                row.child(copy.on_click(cx.listener(move |view, _, _, cx| {
                    if has_code {
                        view.copy_personal_code(index, cx);
                    } else {
                        view.copy_saved_personal_field(index, cx);
                    }
                })))
            })
    }
}

#[allow(clippy::struct_excessive_bools)]
struct PersonalActions {
    secret: bool,
    empty: bool,
    has_code: bool,
    public_key: bool,
    website: Option<String>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[cfg(not(target_family = "wasm"))]
    fn passkey_labels_match_the_public_webauthn_id_prefix() {
        let mut id = [0; 32];
        id[..6].copy_from_slice(&[0xfb, 0xff, 0xff, 0, 1, 2]);
        assert_eq!(passkey_label(&id), "Passkey -___AAEC…");
        assert_eq!(passkey_choice(&id, ""), passkey_label(&id));
        assert_eq!(passkey_choice(&id, "alice"), "alice · Passkey -___AAEC…");
        assert_ne!(passkey_label(&id), passkey_label(&[0; 32]));
    }

    #[test]
    fn favoriting_preserves_everything_else() {
        let mut original = PersonalSecret::generic("Test".into(), "secret".into());
        original.tags.push("work".into());
        let favorite = favorite_item(&original, true).unwrap();
        let mut expected = serde_json::to_value(&original).unwrap();
        expected["favorite"] = true.into();
        assert_eq!(serde_json::to_value(&favorite).unwrap(), expected);
        assert_eq!(favorite_item(&favorite, false).unwrap(), original);
    }

    #[test]
    fn concealed_values_only_appear_after_reveal() {
        let mut field = PersonalField::new(
            "password",
            "Password",
            PersonalFieldType::Concealed,
            "secret value",
        );
        assert_eq!(field_text(&field, false), "••••••••");
        assert_eq!(field_text(&field, true), "secret value");
        field.concealed = false;
        assert_eq!(field_text(&field, false), "••••••••");
        let mut field =
            PersonalField::new("username", "Username", PersonalFieldType::Text, "alice");
        assert_eq!(field_text(&field, false), "alice");
        field.concealed = true;
        assert_eq!(field_text(&field, false), "••••••••");
    }

    #[test]
    fn card_numbers_are_grouped_in_fours_and_hidden_to_the_last_four() {
        assert_eq!(
            *grouped_card_number("4111111111114242"),
            "4111 1111 1111 4242"
        );
        assert_eq!(
            *grouped_card_number("3782-822463-10005"),
            "3782 8224 6310 005"
        );
        assert_eq!(masked_card_number("4242"), "•••• •••• •••• 4242");
        let mut number = PersonalField::new(
            "number",
            "Card number",
            PersonalFieldType::CardNumber,
            "4111 1111 1111 4242",
        );
        assert_eq!(
            card_number_text(&number, false)
                .as_deref()
                .map(String::as_str),
            Some("•••• •••• •••• 4242")
        );
        assert_eq!(
            card_number_text(&number, true)
                .as_deref()
                .map(String::as_str),
            Some("4111 1111 1111 4242")
        );
        number.value = "not a number".into();
        assert!(card_number_text(&number, false).is_none());
    }

    #[test]
    fn saved_text_card_numbers_stay_masked_until_revealed() {
        let mut card = PersonalSecret::template(PersonalSecretKind::Card, "Imported".into());
        let number = &mut card.sections[0].fields[1];
        number.field_type = PersonalFieldType::Text;
        number.concealed = false;
        number.value = "4111-1111-1111-4242".into();
        let number = &card.sections[0].fields[1];
        assert!(number.card_ending().is_none());
        assert!(field_is_secret(&card, number));
        assert!(saved_input(&card, 1, number, false).1);
        let (value, masked) = saved_input(&card, 1, number, true);
        assert!(!masked);
        assert_eq!(*value, "4111-1111-1111-4242");
        let draft = Draft::from_item(&card, |seed| seed.concealed);
        assert!(draft.row(1).unwrap().inputs);
        assert!(!number.concealed);

        card.kind = PersonalSecretKind::Generic;
        assert!(!saved_input(&card, 1, &card.sections[0].fields[1], false).1);
    }

    #[test]
    fn cards_show_their_ending_and_one_expiry_row() {
        let mut card = PersonalSecret::template(PersonalSecretKind::Card, "Visa".into());
        assert_eq!(item_subtitle(&card), None);
        assert!(joined_expiry(&card).is_none());
        for (field, value) in card.sections[0].fields.iter_mut().zip([
            "John Doe",
            "4111111111114242",
            "8",
            "2029",
            "123",
        ]) {
            field.value = value.into();
        }
        assert_eq!(item_subtitle(&card).as_deref(), Some("Card ending 4242"));
        let expiry = joined_expiry(&card).unwrap();
        assert_eq!((expiry.month, expiry.year), (2, 3));
        assert_eq!(*saved_text(&card, 2), "08/29");
        assert_eq!(*saved_text(&card, 3), "2029");
        assert_eq!(expiry_text("12", "31"), "12/31");
        card.kind = PersonalSecretKind::Generic;
        assert_eq!(item_subtitle(&card), None);
        assert!(joined_expiry(&card).is_none());
    }

    #[test]
    fn only_ssh_keys_have_a_public_key_row() {
        let key = PersonalSecret::template(PersonalSecretKind::SshKey, "Deploy".into());
        let fields: Vec<_> = item_fields(&key).collect();
        assert!(!is_public_key(&key, fields[0]));
        assert!(is_public_key(&key, fields[1]));
        let custom = PersonalField::new("custom-0", "Public key", PersonalFieldType::Text, "");
        assert!(is_public_key(&key, &custom));
        let note = PersonalSecret::template(PersonalSecretKind::SecureNote, "Note".into());
        assert!(!is_public_key(&note, &custom));
    }

    #[test]
    fn clearing_details_discards_values_reveals_and_pending_reads() {
        let mut detail = PersonalDetail {
            item: Some(PersonalSecret::generic("Test".into(), "secret".into())),
            ..PersonalDetail::default()
        };
        detail.revealed.insert(0);
        assert!(detail.has_value(0));
        assert!(!detail.has_value(1));
        let generation = detail.generation;
        detail.clear();
        assert!(detail.item.is_none());
        assert!(detail.revealed.is_empty());
        assert!(!detail.has_value(0));
        assert_ne!(detail.generation, generation);
    }

    #[test]
    fn only_valid_one_time_codes_keep_the_countdown_running() {
        let mut item = PersonalSecret::template(PersonalSecretKind::Login, "Login".into());
        assert!(!has_one_time_code(&item));
        item.sections[0].fields[3].value = "otpauth://totp/Example".into();
        assert!(!has_one_time_code(&item));
        item.sections[0].fields[3].value = "JBSWY3DPEHPK3PXP".into();
        assert!(has_one_time_code(&item));
    }

    #[test]
    fn section_headings_skip_the_item_type_and_empty_sections() {
        let login = PersonalSecret::template(PersonalSecretKind::Login, "Login".into());
        assert!(!has_section_groups(&login));
        let mut identity = factorseal::personal::templates::new_item(PersonalSecretKind::Identity);
        assert!(!has_section_groups(&identity));
        identity.sections[0].fields[0].value = "Alice".into();
        identity.sections[1].fields[1].value = "+380".into();
        assert!(has_section_groups(&identity));
        assert_eq!(
            section_heading(&identity, &identity.sections[0]),
            Some("Identification")
        );
        let card = factorseal::personal::templates::new_item(PersonalSecretKind::Card);
        assert_eq!(section_heading(&card, &card.sections[0]), None);
        assert_eq!(
            section_heading(&card, &card.sections[1]),
            Some("Contact Information")
        );
    }

    #[test]
    fn rows_scroll_just_far_enough_to_show() {
        let viewport = Bounds::new(point(px(0.), px(100.)), size(px(500.), px(400.)));
        let row =
            |top: f32, height: f32| Bounds::new(point(px(0.), px(top)), size(px(500.), px(height)));
        assert_eq!(
            offset_showing(px(0.), px(600.), viewport, row(200., 80.)),
            px(0.)
        );
        assert_eq!(
            offset_showing(px(0.), px(600.), viewport, row(560., 80.)),
            px(-140.)
        );
        assert_eq!(
            offset_showing(px(-300.), px(600.), viewport, row(40., 80.)),
            px(-240.)
        );
        assert_eq!(
            offset_showing(px(0.), px(600.), viewport, row(600., 500.)),
            px(-500.)
        );
        assert_eq!(
            offset_showing(px(0.), px(100.), viewport, row(900., 80.)),
            px(-100.)
        );
    }

    #[test]
    fn undoing_a_delete_reopens_the_item_and_redoing_it_leaves() {
        let entry = factorseal::VaultEntryMetadata {
            access_project: None,
            display_name: Some("Hetzner Cloud".into()),
            display_type: Some("Login".into()),
            display_username: None,
            display_website: None,
            updated_at: None,
            favorite: false,
            document_kind: factorseal::DocumentKind::LocalKeyring,
            partition: PERSONAL_SECRET_NAMESPACE.to_vec(),
            address: factorseal::SecretAddress::new("hetzner".to_owned(), None).unwrap(),
        };
        let entries = [entry];
        assert_eq!(
            reopen_after(Direction::Undo, "hetzner", false, &entries),
            Reopen::Item(&entries[0])
        );
        assert_eq!(
            reopen_after(Direction::Undo, "other", true, &entries),
            Reopen::List
        );
        assert_eq!(
            reopen_after(Direction::Redo, "hetzner", true, &[]),
            Reopen::List
        );
        assert_eq!(
            reopen_after(Direction::Redo, "hetzner", false, &[]),
            Reopen::Stay
        );
    }

    #[test]
    fn modified_dates_are_shown_in_the_given_time_zone() {
        let utc = jiff::tz::TimeZone::UTC;
        assert_eq!(
            modified_text(1_791_590_400, &utc).as_deref(),
            Some("Modified 10 October 2026")
        );
        assert_eq!(
            modified_text(1_791_590_399, &utc).as_deref(),
            Some("Modified 9 October 2026")
        );
        assert_eq!(modified_text(0, &utc), None);
        assert_eq!(modified_text(u64::MAX, &utc), None);
    }
}
