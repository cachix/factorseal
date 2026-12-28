//! Keep read-only views redacted. Editing is an explicit, versioned request.
use super::*;
use factorseal::transfer::UnusableData;
mod picker;
mod review;
use factorseal::personal::{generator::Strength, totp};
use picker::type_name;
use review::{Confirmation, Save};
use serde_json::Value;
use std::collections::{HashMap, HashSet};
use std::rc::Rc;
use std::time::Instant;

mod card;
mod creation;
mod recover;
use creation::Creation;
pub(super) use recover::Parked;

// Rows keep their index until Save, even after Remove or Undo.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub(super) struct Row(usize, usize);

impl Row {
    fn key(self, name: &str) -> String {
        format!("{name}-{}-{}", self.0, self.1)
    }
}

struct Reveal {
    row: Row,
    value: Zeroizing<String>,
    at: Instant,
}

enum CodeState {
    Loading,
    Fetched(Instant),
    Stale,
}

pub(super) struct ItemPage {
    item: Rc<Item>,
    list_scroll: Option<ScrollHandle>,
    // Only editors opened from a detail page have a detail page to go back to.
    detail_scroll: Option<ScrollHandle>,
    pub(super) activity: Option<(activity::Log, ScrollHandle)>,
    recent: Option<activity::Log>,
    all_recent: bool,

    pub(super) editing: bool,
    confirm: Option<Confirmation>,
    removed: HashSet<Row>,
    shown: Option<Reveal>,
    scan: Option<Row>,
    // The target row and its preview. Dropping either zeroizes the password.
    generate: Option<(Row, Option<super::generator::Preview>)>,
    rating: Option<(Row, Strength)>,
    rating_job: Option<gpui::Task<()>>,
    codes: Vec<Code>,
    code_state: CodeState,
    copied: Option<(Row, Instant)>,
    pub(super) picker: Option<picker::FieldPicker>,
    pub(super) pending_field: Option<FieldType>,
    hidden: HashSet<Row>,
    added: HashSet<Row>,
    changing: Option<Row>,
    make_visible: Option<FieldType>,
    original: HashMap<Row, (FieldType, bool)>,
    template_ids: HashMap<Row, String>,
    pub(super) focus: Option<String>,
    pub(super) validation: Option<(String, String)>,
}

fn kept_from_import(item: &Item) -> Option<String> {
    let kept: Vec<_> = item
        .retained
        .iter()
        .filter(|data| **data != UnusableData::Passkeys || item.passkeys.is_empty())
        .map(|data| super::transfer::retained_label(*data))
        .collect();
    (!kept.is_empty()).then(|| format!("Kept from import: {}.", kept.join(", ")))
}

fn text(field: &Field) -> Zeroizing<String> {
    Zeroizing::new(match &field.value {
        Some(Value::String(s)) => s.clone(),
        Some(Value::Null) | None => String::new(),
        Some(value) => value.to_string(),
    })
}

fn placeholder(field: &Field) -> &str {
    match field.kind {
        FieldType::Totp => "Setup key or otpauth URL",
        FieldType::MonthYear => "MM/YY",
        FieldType::Url => "https://",
        FieldType::Concealed if field.id == "password" => "Enter or generate a password",
        _ if field.id == "username" => "Email or username",
        FieldType::Email => "name@example.com",
        FieldType::Phone => "Phone number",
        FieldType::Date => "YYYY-MM-DD",
        _ if field.label.is_empty() => "Value",
        _ => "",
    }
}

fn custom(section: &Section, field: &Field) -> bool {
    section.id == "custom" || field.id.starts_with("custom-")
}

fn rows(item: &Item) -> impl Iterator<Item = (Row, &Section, &Field)> {
    item.sections.iter().enumerate().flat_map(|(s, section)| {
        section
            .fields
            .iter()
            .enumerate()
            .map(move |(f, field)| (Row(s, f), section, field))
    })
}

// A shortcut must identify exactly one field. Imported items can repeat
// field IDs in different sections. A custom field must not shadow a template.
pub(super) fn unique_field(
    item: &Item,
    matches: impl Fn(&Field) -> bool,
) -> Option<(Row, &Section, &Field)> {
    let mut matching = rows(item).filter(|(_, _, field)| matches(field));
    let first = matching.next()?;
    matching.next().is_none().then_some(first)
}

pub(super) fn template_field<'a>(
    item: &'a Item,
    id: &str,
) -> Option<(Row, &'a Section, &'a Field)> {
    unique_field(item, |f| f.id == id).filter(|(_, section, f)| !custom(section, f))
}

fn visible(field: &Field) -> Option<&str> {
    (!field.concealed)
        .then_some(field.value.as_ref()?.as_str()?.trim())
        .filter(|s| !s.is_empty())
}

fn expiry(item: &Item) -> Option<(Row, Row, String)> {
    if item.kind != Kind::Card {
        return None;
    }
    let (month, _, month_field) = template_field(item, "expMonth")?;
    let (year, _, year_field) = template_field(item, "expYear")?;
    if month.0 != year.0 {
        return None;
    }
    let (m, y) = (visible(month_field)?, visible(year_field)?);
    Some((month, year, short_expiry(m, y)))
}

fn short_expiry(m: &str, y: &str) -> String {
    let short = if y.len() == 4 && y.bytes().all(|b| b.is_ascii_digit()) {
        &y[2..]
    } else {
        y
    };
    format!("{m:0>2}/{short}")
}

fn empty_field(id: String, label: &str, kind: FieldType) -> Field {
    Field {
        id,
        label: label.to_string(),
        concealed: matches!(
            kind,
            FieldType::Concealed | FieldType::Totp | FieldType::CardNumber
        ),
        kind,
        source_type: None,
        filled: false,
        value: None,
        link: None,
        ending: None,
    }
}

fn missing_fields(item: &Item) -> Vec<(String, String, Field)> {
    use factorseal::personal::templates;

    let template = templates::new_item(crate::items::kind_to_core(item.kind));
    let mut draft = crate::items::draft(&template, None);
    let ids: HashSet<_> = rows(item).map(|(_, _, f)| f.id.as_str()).collect();
    let mut missing = Vec::new();
    for section in &mut draft.sections {
        for field in section.fields.drain(..) {
            if ids.contains(field.id.as_str())
                || (field.id == "expiry" && (ids.contains("expYear") || ids.contains("expMonth")))
            {
                continue;
            }
            missing.push((section.id.clone(), section.label.clone(), field));
        }
    }
    missing
}

impl ItemPage {
    pub(super) fn kind(&self) -> Kind {
        self.item.kind
    }

    fn revealed(&self, row: Row) -> Option<&Zeroizing<String>> {
        self.shown
            .as_ref()
            .filter(|shown| shown.row == row)
            .map(|shown| &shown.value)
    }

    fn reveal(&mut self, row: Row, value: Zeroizing<String>) {
        self.shown = Some(Reveal {
            row,
            value,
            at: Instant::now(),
        });
    }

    pub(super) fn hide_expired(&mut self) -> bool {
        self.shown
            .take_if(|shown| shown.at.elapsed() >= REVEAL_TIME)
            .is_some()
    }

    fn toggle_reveal(&mut self, row: Row) {
        if self.revealed(row).is_some() {
            self.shown = None;
        } else {
            self.reveal(row, Zeroizing::new(String::new()));
        }
    }

    fn primary_copy(&self) -> Option<(Row, &'static str, &'static str)> {
        Some(match self.item.kind {
            Kind::Login => {
                let (row, _, _) = template_field(&self.item, "password")
                    .filter(|(_, _, f)| f.filled && f.concealed && f.kind != FieldType::Totp)?;
                (row, "Copy password", "Password copied")
            }
            Kind::Card => (
                self.card_number_row()?,
                "Copy card number",
                "Card number copied",
            ),
            _ => return None,
        })
    }

    fn card_number_row(&self) -> Option<Row> {
        if self.item.kind != Kind::Card {
            return None;
        }
        template_field(&self.item, "number")
            .filter(|(_, _, f)| f.filled && f.concealed && f.kind != FieldType::Totp)
            .map(|(row, _, _)| row)
    }

    pub(super) fn nested_field_choice(&self) -> bool {
        self.pending_field.is_some() || self.make_visible.is_some()
    }

    pub(super) fn has_actions(&self) -> bool {
        self.confirm.is_some() || self.generate.is_some()
    }

    pub(super) fn dismiss_actions(&mut self) {
        self.picker = None;
        self.pending_field = None;
        self.confirm = None;
        self.generate = None;
    }

    pub(super) fn follow_generator(&mut self, options: factorseal::personal::generator::Options) {
        if let Some((_, preview)) = &mut self.generate {
            super::generator::Preview::follow(preview, options);
        }
    }

    // A new item takes its name and username from the code. A saved one keeps its own.
    fn scan_names(&self, issuer: Option<&str>, account: Option<&str>) -> Vec<(String, String)> {
        if self.item.version.is_some() {
            return Vec::new();
        }
        let username = template_field(&self.item, "username").map(|(row, ..)| row.key("value"));
        [(Some("item-title".to_owned()), issuer), (username, account)]
            .into_iter()
            .filter_map(|(key, name)| Some((key?, scan_name(name))))
            .filter(|(_, name)| !name.is_empty())
            .collect()
    }

    pub(super) fn generator_preview(&self) -> Option<&super::generator::Preview> {
        self.generate.as_ref()?.1.as_ref()
    }

    pub(super) fn generator_preview_mut(&mut self) -> Option<&mut super::generator::Preview> {
        self.generate.as_mut()?.1.as_mut()
    }

    pub(super) fn replace_generator(&mut self, next: Option<super::generator::Preview>) {
        if let Some((_, preview)) = &mut self.generate {
            *preview = next;
        }
    }

    fn new(mut item: Item, editing: bool) -> Self {
        if !editing && item.notes_filled && !item.sections.iter().any(|s| s.id == "notes") {
            let mut notes = empty_field("notes".into(), "Notes", FieldType::Multiline);
            notes.concealed = true;
            notes.filled = true;
            item.sections.push(Section {
                id: "notes".into(),
                label: "Notes".into(),
                fields: vec![notes],
            });
        }
        let hidden = rows(&item)
            .filter(|(row, section, field)| {
                editing
                    && !field.filled
                    && text(field).is_empty()
                    && (item.version.is_some()
                        || (section.id == "notes" && item.kind != Kind::SecureNote)
                        || (item.kind == Kind::Login && field.kind == FieldType::Totp)
                        || (item.kind == Kind::Card
                            && !matches!(
                                field.id.as_str(),
                                "cardholderName" | "number" | "code" | "expiry"
                            ))
                        || (item.kind == Kind::Identity
                            && !matches!(
                                field.id.as_str(),
                                "firstName" | "lastName" | "email" | "cellphone"
                            ))
                        || (item.kind == Kind::ApiCredential && row.1 > 1))
            })
            .map(|(row, _, _)| row)
            .collect();
        Self {
            hidden,
            recent: None,
            all_recent: false,
            added: HashSet::new(),
            changing: None,
            make_visible: None,
            original: HashMap::new(),
            template_ids: HashMap::new(),
            focus: None,
            validation: None,
            item: Rc::new(item),
            list_scroll: None,
            detail_scroll: None,
            activity: None,

            editing,
            confirm: None,
            removed: HashSet::new(),
            shown: None,
            scan: None,
            generate: None,
            rating: None,
            rating_job: None,
            codes: Vec::new(),
            code_state: CodeState::Loading,
            copied: None,
            picker: None,
            pending_field: None,
        }
    }

    // Keep typed values in their protected input buffers, including values
    // that have no matching field in the new template.
    fn carry_fields(
        &mut self,
        old: &Self,
        value: impl Fn(&str) -> Zeroizing<String>,
    ) -> Vec<(Row, Row)> {
        let mut moved = Vec::new();
        for (from, section, field) in rows(&old.item) {
            if old.hidden.contains(&from)
                || old.removed.contains(&from)
                || value(&from.key("value")).is_empty()
            {
                continue;
            }
            let label = if custom(section, field) {
                value(&from.key("label")).to_string()
            } else {
                field.label.clone()
            };
            let id = if custom(section, field) {
                old.template_ids.get(&from).filter(|_| label == field.label)
            } else {
                Some(&field.id)
            };
            let matching = rows(&self.item)
                .find(|(row, _, other)| {
                    id == Some(&other.id)
                        && !moved.iter().any(|(_, to)| to == row)
                        && other.kind == field.kind
                        && other.concealed == field.concealed
                })
                .map(|(row, _, _)| row);
            let to = if let Some(row) = matching {
                self.hidden.remove(&row);
                row
            } else {
                self.add(field.kind.clone(), false);
                let item = Rc::get_mut(&mut self.item).expect("fresh template");
                let index = item.sections.iter().position(|s| s.id == "custom").unwrap();
                let fields = &mut item.sections[index].fields;
                let row = Row(index, fields.len() - 1);
                let target = &mut fields[row.1];
                target.concealed |= field.concealed;
                target.label = label;
                if let Some(id) = id {
                    self.template_ids.insert(row, id.clone());
                }
                row
            };
            moved.push((from, to));
        }
        self.focus = None;
        moved
    }

    fn free_id(&self, prefix: &str) -> String {
        (0..=rows(&self.item).count())
            .map(|i| format!("{prefix}-{i}"))
            .find(|id| !rows(&self.item).any(|(_, _, f)| f.id == *id))
            .unwrap()
    }

    fn add(&mut self, kind: FieldType, website: bool) {
        let (section, label, prefix) = if website {
            ("account", "Login", "url")
        } else {
            ("custom", "Custom fields", "custom")
        };
        let id = self.free_id(prefix);
        let name = match kind {
            FieldType::Url if website => "Website",
            _ => "",
        };
        self.append(section, label, empty_field(id, name, kind));
    }

    fn append(&mut self, section: &str, label: &str, field: Field) -> Option<Row> {
        let item = Rc::get_mut(&mut self.item)?;
        let index = item
            .sections
            .iter()
            .position(|s| s.id == section)
            .unwrap_or_else(|| {
                item.sections.push(Section {
                    id: section.into(),
                    label: label.into(),
                    fields: Vec::new(),
                });
                item.sections.len() - 1
            });
        let row = Row(index, item.sections[index].fields.len());
        self.focus = Some(row.key(if custom(&item.sections[index], &field) {
            "label"
        } else {
            "value"
        }));
        self.added.insert(row);
        item.sections[index].fields.push(field);
        self.picker = None;
        Some(row)
    }

    pub(super) fn invalidate_codes(&mut self) {
        self.codes.clear();
        self.code_state = CodeState::Stale;
    }

    fn code(&self, section: &Section, field: &Field) -> Option<(&str, u64, u64)> {
        let CodeState::Fetched(at) = self.code_state else {
            return None;
        };
        let elapsed = at.elapsed().as_secs();
        let code = self
            .codes
            .iter()
            .find(|c| c.section == section.id && c.field == field.id)?;
        let left = code.remaining.saturating_sub(elapsed);
        (left > 0).then_some((&code.value.0, left, code.period))
    }

    fn parse_value(
        &self,
        row: Row,
        field: &Field,
        label: &str,
        input: &str,
    ) -> Result<Option<Value>, (String, String)> {
        let changed = text(field).as_str() != input;
        // A concealed imported URL must not be exposed in the review
        // sheet or silently grant Autofill to a different destination.
        if self.item.kind == Kind::Login
            && field.kind == FieldType::Url
            && field.concealed
            && changed
            && crate::autofill::linked_destination(input).is_some()
        {
            return Err((
                row.key("value"),
                "Use a visible Website field to link this login.".into(),
            ));
        }
        let present = !input.is_empty();
        if self.added.contains(&row) && !present {
            return Err((
                row.key("value"),
                format!("Enter a value for {label} or remove the field."),
            ));
        }
        if field.kind == FieldType::Totp
            && present
            && (changed || self.original.contains_key(&row))
            && factorseal::personal::totp::stored(input).is_none()
        {
            return Err((
                row.key("value"),
                "Check the setup key or scan a QR code.".into(),
            ));
        }

        let parsed = if !changed {
            field.value.clone()
        } else if matches!(field.value, Some(Value::Array(_) | Value::Object(_))) {
            Some(
                serde_json::from_str(input)
                    .map_err(|_| (row.key("value"), format!("Enter valid JSON for {label}.")))?,
            )
        } else {
            Some(Value::String(input.to_string()))
        };

        Ok(parsed)
    }

    fn draft(&self, value: impl Fn(&str) -> String) -> Result<Draft, (String, String)> {
        let title = value("item-title").trim().to_string();
        if title.is_empty() {
            return Err(("item-title".into(), "Give the item a name.".into()));
        }
        let mut draft = Draft {
            id: self.item.id.clone(),
            kind: self.item.kind,
            title,
            favorite: self.item.favorite,
            notes: self.item.notes.clone(),
            sections: Vec::new(),
        };
        let new_card_expiry = match Creation::layout(self) {
            Some(Creation::Card([_, expiry, _, _])) => Some(expiry),
            _ => None,
        };
        let mut filled = false;
        for (s, section) in self.item.sections.iter().enumerate() {
            let mut fields = Vec::new();
            for (f, field) in section.fields.iter().enumerate() {
                let row = Row(s, f);
                if self.removed.contains(&row) {
                    continue;
                }
                let hidden = self.hidden.contains(&row);
                let label = if custom(section, field) && !hidden {
                    let name = value(&row.key("label"));
                    if name.trim().is_empty() {
                        type_name(&field.kind).into()
                    } else {
                        name.trim().to_string()
                    }
                } else {
                    field.label.clone()
                };
                let mut input = if hidden {
                    text(field)
                } else {
                    Zeroizing::new(value(&row.key("value")))
                };
                if Some(row) == new_card_expiry
                    && let Some(date) = creation::compact_expiry(&input)
                {
                    *input = date;
                }
                let parsed = self.parse_value(row, field, &label, &input)?;
                let present = !input.is_empty();
                filled |= present;
                fields.push(Field {
                    id: field.id.clone(),
                    label,
                    kind: field.kind.clone(),
                    source_type: field.source_type.clone(),
                    concealed: field.concealed,
                    filled: present,
                    value: parsed,
                    link: None,
                    ending: None,
                });
            }
            if section.id == "notes" && fields.is_empty() {
                draft.notes = None;
            }
            if !fields.is_empty() || section.fields.is_empty() {
                draft.sections.push(Section {
                    id: section.id.clone(),
                    label: section.label.clone(),
                    fields,
                });
            }
        }
        if self.item.version.is_none() && !filled {
            return Err((String::new(), "Enter at least one value.".into()));
        }
        Ok(draft)
    }
}

type SetupKey = (Zeroizing<String>, Option<String>, Option<String>);

// Sites offer a setup link, or only the key inside it.
fn setup_key(text: &str) -> Option<SetupKey> {
    let text = text.trim();
    match crate::qr::classify(text) {
        Scan::OneTimePassword {
            value,
            issuer,
            account,
        } => Some((value.0, issuer, account)),
        _ => totp::stored(text)
            .filter(|key| !key.is_empty())
            .map(|key| (key, None, None)),
    }
}

// The code names its own account, so treat it as untrusted text.
fn scan_name(name: Option<&str>) -> String {
    name.map(activity::visible_text)
        .unwrap_or_default()
        .trim()
        .to_owned()
}

fn scan_message(account: Option<&str>, replaced: bool) -> String {
    let action = if replaced { "replaced" } else { "added" };
    let name: String = scan_name(account).chars().take(40).collect();
    if name.is_empty() {
        format!("Setup key {action}. Save to keep it.")
    } else {
        format!("Setup key for {name} {action}. Save to keep it.")
    }
}

impl Mobile {
    // A round trip through detail or edit keeps the filtered list in place.
    fn show_item(
        &mut self,
        item: Item,
        editing: bool,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.undo.take_if(|(undo, _)| *undo == Undo::Edit);
        let mut next = ItemPage::new(item, editing);
        let mut scroll = None;
        match std::mem::replace(&mut self.page, Page::Starting) {
            Page::Home => next.list_scroll = Some(self.scroll.clone()),
            Page::Activity(log) => next.activity = Some((log, self.scroll.clone())),
            Page::Item(page) => {
                next.list_scroll = page.list_scroll;
                next.activity = page.activity;
                if editing {
                    next.detail_scroll = Some(self.scroll.clone());
                } else {
                    scroll = page.detail_scroll;
                }
            }
            _ => {}
        }
        window.blur(cx);
        self.clear_page_inputs();
        self.keyboard_anchor = None;
        self.scroll = scroll.unwrap_or_default();
        self.page = Page::Item(Box::new(next));
        cx.notify();
    }

    pub(super) fn return_to_list(&mut self, cx: &mut Context<Self>) {
        let Page::Item(page) = &mut self.page else {
            return;
        };
        if let Some((log, scroll)) = page.activity.take() {
            self.clear_page_inputs();
            self.page = Page::Activity(log);
            self.page_id = std::mem::discriminant(&self.page);
            self.scroll = scroll;
            self.keyboard_anchor = None;
            cx.notify();
            return;
        }
        let scroll = page.list_scroll.take();
        let unfiltered = self.unfiltered.take();
        let search = self.inputs.remove("search");
        let offset = self.home_offset;
        self.home(cx);
        if let Some(scroll) = scroll {
            self.page_id = std::mem::discriminant(&self.page);
            self.scroll = scroll;
            self.home_offset = offset;
            self.unfiltered = unfiltered;
            if let Some(search) = search {
                self.inputs.insert("search".into(), search);
            }
        }
    }

    pub(super) fn open_item(&mut self, id: String, cx: &mut Context<Self>) {
        self.request(Request::Item { id }, cx, |this, response, window, cx| {
            if let Response::Item { item } = response {
                this.show_item(item, false, window, cx);
                this.tick_item(cx);
            }
        });
    }

    pub(super) fn new_item(&mut self, kind: Kind, cx: &mut Context<Self>) {
        if let Page::Item(page) = &self.page
            && page.editing
            && page.item.version.is_none()
        {
            if page.item.kind != kind {
                self.request(Request::Template { kind }, cx, |this, response, _, cx| {
                    if let (Page::Item(old), Response::Draft { item }) = (&this.page, response) {
                        let mut next = ItemPage::new(item, true);
                        next.list_scroll.clone_from(&old.list_scroll);
                        let moves =
                            next.carry_fields(old, |key| Zeroizing::new(this.value(key, cx)));
                        let mut inputs = std::mem::take(&mut this.inputs);
                        for (from, to) in moves {
                            if let Some(input) = inputs.remove(&from.key("value")) {
                                this.inputs.insert(to.key("value"), input);
                            }
                        }
                        inputs.retain(|k, _| k == "search" || k == "item-title");
                        this.inputs.extend(inputs);
                        this.page = Page::Item(Box::new(next));
                        this.scroll = ScrollHandle::new();
                    }
                });
            }
            return;
        }
        self.edit_item(Request::Template { kind }, cx);
    }

    pub(super) fn edit_item(&mut self, request: Request, cx: &mut Context<Self>) {
        self.request(request, cx, |this, response, window, cx| {
            if let Response::Draft { item } = response {
                this.show_item(item, true, window, cx);
            }
        });
    }

    pub(super) fn saved_item_id(&self) -> Option<String> {
        match &self.page {
            Page::Item(page) if page.item.version.is_some() => Some(page.item.id.clone()),
            _ => None,
        }
    }

    fn item_changed(&self, page: &ItemPage, cx: &App) -> bool {
        page.editing
            && (self.edited_text("item-title", &page.item.title, cx)
                || !page.removed.is_empty()
                || !page.original.is_empty()
                || rows(&page.item)
                    .filter(|(r, _, _)| !page.hidden.contains(r))
                    .any(|(row, section, field)| {
                        self.edited_text(&row.key("value"), &text(field), cx)
                            || (custom(section, field)
                                && self.edited_text(&row.key("label"), &field.label, cx))
                    }))
    }

    // A field that has not been drawn yet has no input and no edits.
    fn edited_text(&self, key: &str, saved: &str, cx: &App) -> bool {
        self.inputs
            .get(key)
            .is_some_and(|input| input.read(cx).value().as_str() != saved)
    }

    // Give a valid edit one chance to finish before the deadline. A lock
    // notification always takes priority, even if storage is still busy.
    pub(super) fn save_before_timeout(&mut self, cx: &mut Context<Self>) -> bool {
        let Page::Item(page) = &self.page else {
            return false;
        };
        if !page.editing
            || self.save_attempt == Some(self.last_input)
            || self.has_sheet()
            || !self.inputs.contains_key("item-title")
        {
            return false;
        }
        if !self.item_changed(page, cx) {
            return false;
        }
        self.save_attempt = Some(self.last_input);
        self.save_item(Save::Timeout, cx);
        self.busy
    }

    fn save_item(&mut self, intent: Save, cx: &mut Context<Self>) {
        let Page::Item(page) = &self.page else { return };
        if self
            .inputs
            .iter()
            .any(|(key, input)| key != "search" && input.read(cx).allocation_failed())
        {
            self.message("One field could not be loaded. Nothing was saved.");
            return;
        }
        let version = page.item.version.clone();
        let item = match page.draft(|key| {
            if self.inputs.contains_key(key) {
                self.value(key, cx)
            } else {
                std::mem::take(&mut *page.saved_text(key))
            }
        }) {
            Ok(item) => item,
            Err((key, message)) => {
                if let Page::Item(page) = &mut self.page
                    && !key.is_empty()
                {
                    page.focus = Some(key.clone());
                    page.validation = Some((key, message));
                    self.notice = None;
                } else {
                    self.message(message);
                }
                cx.notify();
                return;
            }
        };
        if intent == Save::Copy {
            if matches!(page.confirm, Some(Confirmation::Conflict { .. })) {
                self.finish_dismiss(cx);
                self.write_draft(review::as_copy(item), cx);
            }
            return;
        }
        let review = page.review(&item);
        // A timeout must never approve a destructive change. On confirmation,
        // recheck both the affected rows and the exact Autofill destinations.
        if review.is_some() && (intent != Save::Confirmed || page.confirm != review) {
            if intent != Save::Timeout
                && let Page::Item(page) = &mut self.page
            {
                page.shown = None;
                page.confirm = review;
                cx.notify();
            }
            return;
        }
        if intent == Save::Confirmed {
            self.finish_dismiss(cx);
        }
        self.write_draft(Request::Save { item, version }, cx);
    }

    fn write_draft(&mut self, request: Request, cx: &mut Context<Self>) {
        self.edited.clear();
        let before = match &request {
            Request::Save { version, .. } => version.clone(),
            _ => None,
        };
        self.request(request, cx, move |this, response, _, cx| {
            if let Response::Saved { id, version } = response {
                let changed = before.as_ref().is_some_and(|before| *before != version);
                this.undo = None;
                if before.is_none() || changed {
                    this.note_write(&id);
                }
                this.finish_save(id, changed, cx);
            }
        });
        // Most saves finish before a progress label could be read.
        let epoch = self.epoch;
        cx.spawn(async move |this, cx| {
            cx.background_executor()
                .timer(Duration::from_millis(300))
                .await;
            let _ = this.update(cx, |this, cx| {
                if this.busy && this.epoch == epoch {
                    this.saving = true;
                    cx.notify();
                }
            });
        })
        .detach();
    }

    pub(super) fn item_back(&mut self, cx: &mut Context<Self>) {
        let Page::Item(page) = &self.page else { return };
        if self.item_changed(page, cx) {
            if let Page::Item(page) = &mut self.page {
                page.shown = None;
                page.confirm = Some(Confirmation::Discard);
                page.generate = None;
            }
            cx.notify();
        } else {
            self.leave_item(cx);
        }
    }

    pub(super) fn leave_item(&mut self, cx: &mut Context<Self>) {
        let Page::Item(page) = &self.page else { return };
        if page.editing && page.detail_scroll.is_some() {
            self.open_item(page.item.id.clone(), cx);
        } else {
            self.return_to_list(cx);
        }
    }

    fn delete_item(&mut self, cx: &mut Context<Self>) {
        let Page::Item(page) = &self.page else { return };
        let Some(version) = page.item.version.clone() else {
            return;
        };
        let id = page.item.id.clone();
        let restorable = page.item.passkeys.is_empty();
        self.request(
            Request::Delete { id, version },
            cx,
            move |this, _, _, cx| {
                // A deleted item can no longer be opened from its old event.
                if let Page::Item(page) = &mut this.page {
                    page.activity = None;
                }
                this.return_to_list(cx);
                if restorable {
                    this.notice = None;
                    this.undo = Some((Undo::Delete, Instant::now()));
                } else {
                    this.undo = None;
                    this.message("Login deleted");
                }
            },
        );
    }

    pub(super) fn item_scan(
        &mut self,
        value: Zeroizing<String>,
        issuer: Option<String>,
        account: Option<String>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let Page::Item(page) = &mut self.page else {
            return;
        };
        let Some(row) = page.scan.take().filter(|row| !page.removed.contains(row)) else {
            return;
        };
        let names = page.scan_names(issuer.as_deref(), account.as_deref());
        let key = row.key("value");
        let current = Zeroizing::new(self.value(&key, cx));
        if totp::same_key(&current, &value) {
            self.message("This item already has this one-time password.");
            cx.notify();
            return;
        }
        self.set_value(&key, &value, window, cx);
        drop(value);
        for (key, name) in names {
            if self
                .inputs
                .get(&key)
                .is_some_and(|input| input.read(cx).value().is_empty())
            {
                self.set_value(&key, &name, window, cx);
            }
        }
        self.message(scan_message(
            issuer.or(account).as_deref(),
            !current.is_empty(),
        ));
        cx.notify();
    }

    fn empty_input(&self, key: &str, cx: &App) -> bool {
        self.inputs
            .get(key)
            .is_none_or(|input| input.read(cx).value().is_empty())
    }

    fn paste_setup_key(&mut self, row: Row, window: &mut Window, cx: &mut Context<Self>) {
        let pasted = Zeroizing::new(native::paste(cx).unwrap_or_default());
        let Some((value, issuer, account)) = setup_key(&pasted) else {
            self.message("Copy a setup key or setup link first.");
            return;
        };
        window.blur(cx);
        if let Page::Item(page) = &mut self.page {
            page.scan = Some(row);
        }
        self.item_scan(value, issuer, account, window, cx);
        // Whoever holds the setup key can make codes. Do not leave it behind.
        native::forget_paste(cx);
    }

    pub(super) fn tick_item(&mut self, cx: &mut Context<Self>) {
        let Page::Item(page) = &mut self.page else {
            return;
        };
        if page
            .copied
            .take_if(|(_, time)| time.elapsed() >= Duration::from_secs(2))
            .is_some()
        {
            cx.notify();
        }
        if page.editing {
            return;
        }
        self.refresh_codes(cx);
        self.load_recent(cx);
    }

    fn load_recent(&mut self, cx: &mut Context<Self>) {
        if self.busy || self.poll.is_some() {
            return;
        }
        let Page::Item(page) = &mut self.page else {
            return;
        };
        if page.recent.is_some() {
            return;
        }
        // Read it once for each visit, even if that fails.
        page.recent = Some(activity::Log::from(vec![]));
        let id = page.item.id.clone();
        self.poll(Request::Activity, cx, move |this, response, _| {
            if let (Page::Item(page), Response::Activity { mut entries }) =
                (&mut this.page, response)
                && page.item.id == id
            {
                entries.retain(|entry| entry.item.as_ref() == Some(&id));
                page.recent = Some(entries.into());
            }
        });
    }

    fn refresh_codes(&mut self, cx: &mut Context<Self>) {
        let Page::Item(page) = &mut self.page else {
            return;
        };
        if !rows(&page.item).any(|(_, _, f)| f.filled && f.kind == FieldType::Totp) {
            return;
        }
        if matches!(page.code_state, CodeState::Stale) {
            return;
        }
        if let CodeState::Fetched(at) = page.code_state {
            cx.notify();
            if at.elapsed().as_secs()
                < page
                    .codes
                    .iter()
                    .map(|code| code.remaining)
                    .min()
                    .unwrap_or(30)
            {
                return;
            }
        }
        let id = page.item.id.clone();
        let Some(version) = page.item.version.clone() else {
            return;
        };
        self.poll(
            Request::Codes {
                id,
                action: api::CodeAction::Refresh(version),
            },
            cx,
            |this, response, cx| {
                if let (Page::Item(page), Response::Codes { codes }) = (&mut this.page, response) {
                    page.codes = codes;
                    page.code_state = CodeState::Fetched(Instant::now());
                    cx.notify();
                }
            },
        );
    }

    // Fetch at the moment of the tap or hold. The displayed code may have
    // expired while the finger was down or while the UI was waiting for a poll.
    pub(super) fn copy_code(
        &mut self,
        item: &Item,
        section: String,
        field: String,
        row: Option<Row>,
        cx: &mut Context<Self>,
    ) {
        let Some(version) = item.version.clone() else {
            return;
        };
        let request = Request::Codes {
            id: item.id.clone(),
            action: api::CodeAction::Copy(version),
        };
        self.request(request, cx, move |this, response, _, _| {
            let Response::Codes { codes } = response else {
                return;
            };
            let Some(code) = codes
                .iter()
                .find(|c| c.section == section && c.field == field && c.remaining > 0)
            else {
                this.message("Verification code unavailable.");
                return;
            };
            if let Some(row) = row {
                this.copy_field(row, &code.value.0);
                if let Page::Item(page) = &mut this.page {
                    page.codes = codes;
                    page.code_state = CodeState::Fetched(Instant::now());
                }
            } else {
                this.copy(&code.value.0, Some("One-time password copied"));
            }
        });
    }

    fn copy_field(&mut self, row: Row, text: &str) {
        let Page::Item(page) = &self.page else { return };
        let field = &page.item.sections[row.0].fields[row.1];
        // The fixed copy button has its own success state. Never expose a
        // custom label or the copied value in a notification.
        let feedback = if page
            .primary_copy()
            .is_some_and(|(primary, _, _)| primary == row)
        {
            None
        } else {
            Some(match field.kind {
                FieldType::Totp => "One-time password copied",
                FieldType::CardNumber => "Card number copied",
                FieldType::Url => "Website copied",
                _ if field.id == "username" => "Username copied",
                _ if field.id == "code" && page.item.kind == Kind::Card => "Security code copied",
                _ => "Copied",
            })
        };
        if self.copy(text, feedback)
            && let Page::Item(page) = &mut self.page
        {
            page.shown = None;
            page.copied = Some((row, Instant::now()));
        }
    }

    fn use_field(&mut self, row: Row, copy: bool, cx: &mut Context<Self>) {
        let Page::Item(page) = &mut self.page else {
            return;
        };
        let section = &page.item.sections[row.0];
        let field = &section.fields[row.1];
        if copy && field.kind == FieldType::Totp {
            let item = Rc::clone(&page.item);
            let (section, field) = (section.id.clone(), field.id.clone());
            self.copy_code(&item, section, field, Some(row), cx);
            return;
        }
        if copy
            && let Some((month, _, date)) = expiry(&page.item)
            && row == month
        {
            self.copy_field(row, &date);
            return;
        }
        if !copy && page.revealed(row).is_some() {
            page.shown = None;
            cx.notify();
            return;
        }
        let request = Request::Reveal {
            version: page.item.version.clone(),
            id: page.item.id.clone(),
            section: section.id.clone(),
            field: field.id.clone(),
        };
        self.request(request, cx, move |this, response, _, cx| {
            if let Response::Value { value } = response {
                if copy {
                    this.copy_field(row, &value.0);
                } else if let Page::Item(page) = &mut this.page {
                    page.reveal(row, value.0);
                }
                cx.notify();
            }
        });
    }

    // Score only edits to the actual login password, never a saved value on
    // open. The debounce holds a weak input handle, not the entered password.
    pub(super) fn rate_login_password(
        &mut self,
        source: &Entity<SecretInputState>,
        cx: &mut Context<Self>,
    ) {
        let Page::Item(page) = &mut self.page else {
            return;
        };
        if !page.editing || page.item.kind != Kind::Login {
            return;
        }
        let Some((row, _, _)) = template_field(&page.item, "password") else {
            return;
        };
        if self.inputs.get(&row.key("value")) != Some(source) {
            return;
        }
        page.rating = None;
        // Leaving the editor and sealing drop both the job and the score.
        page.rating_job = Some(Self::rate(source, cx, move |this, strength| {
            if let Page::Item(page) = &mut this.page {
                page.rating = Some((row, strength));
            }
        }));
    }

    // Dropping the task cancels its pending result.
    pub(super) fn rate(
        source: &Entity<SecretInputState>,
        cx: &mut Context<Self>,
        done: impl FnOnce(&mut Self, Strength) + 'static,
    ) -> gpui::Task<()> {
        let input = source.downgrade();
        let epoch = EPOCH.load(Ordering::Acquire);
        cx.spawn(async move |view, cx| {
            cx.background_executor()
                .timer(Duration::from_millis(350))
                .await;
            if EPOCH.load(Ordering::Acquire) != epoch {
                return;
            }
            let Ok(password) = input.read_with(cx, |field, _| field.value()) else {
                return;
            };
            if password.is_empty() {
                return;
            }
            let strength = cx
                .background_executor()
                .spawn(async move { Strength::of(&password) })
                .await;
            let _ = view.update(cx, |this, cx| {
                if this.epoch == epoch {
                    done(this, strength);
                    cx.notify();
                }
            });
        })
    }

    fn password_rating(&self, row: Row) -> Option<Div> {
        let Page::Item(page) = &self.page else {
            return None;
        };
        let (_, strength) = page
            .rating
            .filter(|(target, _)| *target == row && !page.removed.contains(&row))?;
        Some(self.strength_text(strength))
    }

    pub(super) fn strength_text(&self, strength: Strength) -> Div {
        div()
            .text_sm()
            .font_weight(FontWeight::MEDIUM)
            .text_color(if strength == Strength::Weak {
                self.colors.red
            } else {
                self.colors.muted
            })
            .say(super::generator::strength_label(strength))
    }

    pub(super) fn use_generated(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Page::Item(page) = &self.page else { return };
        let Some(row) = page
            .generate
            .as_ref()
            .map(|(row, _)| *row)
            .filter(|row| !page.removed.contains(row))
        else {
            return;
        };
        let Some(password) = self.generated_password(super::generator::Target::Field) else {
            return;
        };
        self.set_value(&row.key("value"), &password, window, cx);
        drop(password);
        if let Page::Item(page) = &mut self.page
            && page.item.kind == Kind::Login
            && template_field(&page.item, "password").is_some_and(|(target, _, _)| target == row)
        {
            page.rating_job = None;
            page.rating = Some((row, self.generator.strength()));
        }
        self.notice = None;
        self.dismiss_sheet(cx);
    }

    fn favorite_item(&mut self, cx: &mut Context<Self>) {
        let Page::Item(page) = &self.page else { return };
        let request = Request::Favorite {
            id: page.item.id.clone(),
            favorite: !page.item.favorite,
        };
        self.request(request, cx, |this, response, _, cx| {
            if let Response::Saved { id, .. } = response {
                this.note_write(&id);
                this.open_item(id, cx);
            }
        });
    }

    pub(super) fn note_write(&mut self, id: &str) {
        let now = SystemTime::now().duration_since(SystemTime::UNIX_EPOCH);
        self.written = now.ok().map(|now| (id.to_owned(), now.as_secs()));
    }

    fn toggle_number(&mut self, row: Row, cx: &mut Context<Self>) {
        let Page::Item(page) = &mut self.page else {
            return;
        };
        if !page.editing {
            self.use_field(row, false, cx);
        } else if self
            .inputs
            .get(&row.key("value"))
            .is_some_and(|input| input.read(cx).value().is_empty())
        {
            page.focus = Some(row.key("value"));
        } else {
            page.toggle_reveal(row);
        }
        cx.notify();
    }

    fn add_from_detail(&mut self, cx: &mut Context<Self>) {
        let Page::Item(page) = &self.page else { return };
        self.request(
            Request::Edit {
                id: page.item.id.clone(),
            },
            cx,
            |this, response, w, cx| {
                if let Response::Draft { item } = response {
                    this.show_item(item, true, w, cx);
                    this.pick_field(true, w, cx);
                }
            },
        );
    }

    fn begin_edit(&mut self, cx: &mut Context<Self>) {
        if let Page::Item(page) = &self.page {
            self.edit_item(
                Request::Edit {
                    id: page.item.id.clone(),
                },
                cx,
            );
        }
    }

    pub(super) fn item_header(&self, page: &ItemPage, cx: &mut Context<Self>) -> Div {
        let mut bar = div().flex().w_full().items_center().gap_1();
        if page.editing {
            let warning = self.seal_clock().warning();
            let title = if page.item.version.is_none() {
                let kind = crate::items::kind_to_core(page.item.kind).label();
                let title = match kind {
                    "SSH key" | "API credential" => format!("New {kind}"),
                    "Other" => "New item".into(),
                    _ => format!("New {}", kind.to_lowercase()),
                };
                self.button_surface(
                    "change-template",
                    "Change item type",
                    gpui::Corners::all(0.5),
                    |this, window, cx| {
                        if let Page::Item(page) = &mut this.page {
                            page.shown = None;
                        }
                        this.show_picker(window, cx);
                    },
                    cx,
                )
                .bg(gpui::transparent_black())
                .flex_shrink(1.)
                .gap_2()
                .when(warning.is_some(), gpui::Styled::text_lg)
                .min_w_0()
                .px_1()
                .font_weight(FontWeight::SEMIBOLD)
                .child(div().min_w_0().line_height(px(24.)).child(title))
                .child(
                    svg()
                        .data(controls::DOWN)
                        .size(px(18.))
                        .flex_none()
                        .text_color(self.colors.muted),
                )
                .into_any_element()
            } else {
                div().say("Edit item").into_any_element()
            };
            bar = bar
                .min_h(px(48.))
                .text_xl()
                .font_weight(FontWeight::SEMIBOLD)
                .child(title)
                .when_some(warning, |bar, seconds| {
                    bar.justify_between().child(
                        div()
                            .flex_none()
                            .text_sm()
                            .font_weight(FontWeight::NORMAL)
                            .text_color(self.colors.muted)
                            .say(format!("Seals in {seconds}s")),
                    )
                });
        } else {
            bar = bar
                .child(self.icon_button(
                    "back-item",
                    if page.activity.is_some() {
                        "Back to Activity"
                    } else {
                        "Back to vault"
                    },
                    controls::BACK,
                    |this, window, cx| {
                        window.blur(cx);
                        this.item_back(cx);
                    },
                    cx,
                ))
                .child(div().flex_1())
                .child(self.detail_actions(cx));
        }
        bar
    }

    fn detail_actions(&self, cx: &mut Context<Self>) -> Div {
        use gpui::ColorExt as _;
        let edit = self
            .button_surface(
                "edit-item",
                "Edit",
                gpui::Corners {
                    top_left: 0.75,
                    bottom_left: 0.75,
                    ..Default::default()
                },
                |this, _, cx| this.begin_edit(cx),
                cx,
            )
            .px_4()
            .gap_2()
            .child(
                svg()
                    .data(controls::PENCIL)
                    .size(px(17.))
                    .text_color(self.colors.fg),
            )
            .child("Edit");
        let more = self
            .button_surface(
                "item-actions",
                "Item actions",
                gpui::Corners {
                    top_right: 0.75,
                    bottom_right: 0.75,
                    ..Default::default()
                },
                |this, _, _| {
                    if let Page::Item(page) = &mut this.page {
                        page.shown = None;
                    }
                    this.menu = Some(Menu::Item);
                },
                cx,
            )
            .relative()
            .child(
                div()
                    .absolute()
                    .left_0()
                    .top(px(14.))
                    .w(px(1.))
                    .h(px(20.))
                    .bg(self.colors.fg.opacity(0.16)),
            )
            .child(
                svg()
                    .data(controls::MORE)
                    .size(px(21.))
                    .text_color(self.colors.fg),
            );
        div().flex().flex_none().child(edit).child(more)
    }

    pub(super) fn replacing_password(&self, cx: &App) -> bool {
        matches!(&self.page, Page::Item(page) if page.generate.as_ref().is_some_and(|(row, _)| {
            self.inputs.get(&row.key("value")).is_some_and(|i| !i.read(cx).value().is_empty())
        }))
    }

    fn saved_actions(
        &self,
        page: &ItemPage,
        row: Row,
        field: &Field,
        label: &str,
        cx: &mut Context<Self>,
    ) -> Div {
        let revealed = page.revealed(row);
        let mut actions = div().flex().items_center().flex_none();
        if let Some(link) = field
            .link
            .as_deref()
            .filter(|url| factorseal::personal::website::origin(url).is_some())
        {
            let address = link.to_owned();
            actions = actions.child(self.icon_button(
                row.key("open"),
                format!("Open {label}"),
                controls::EXTERNAL,
                move |this, _, _| {
                    if !native::open_website(&address) {
                        this.message("Could not open this website.");
                    }
                },
                cx,
            ));
        }
        if field.concealed && field.kind != FieldType::Totp {
            actions = actions.child(self.icon_button(
                row.key("show"),
                format!(
                    "{} {label}",
                    if revealed.is_some() { "Hide" } else { "Show" }
                ),
                if revealed.is_some() {
                    controls::HIDE
                } else {
                    controls::EYE
                },
                move |this, _, cx| this.use_field(row, false, cx),
                cx,
            ));
        }
        actions = actions.child(self.icon_button(
            row.key("copy"),
            format!("Copy {label}"),
            if page.copied.is_some_and(|(r, _)| r == row) {
                controls::CHECK
            } else {
                controls::COPY
            },
            move |this, _, cx| this.use_field(row, true, cx),
            cx,
        ));
        actions
    }
    pub(super) fn item_footer(&self, page: &ItemPage, cx: &mut Context<Self>) -> Option<Div> {
        let footer = div().flex_none().px_4().pb_4().pt_3();
        if page.editing {
            return Some(
                footer
                    .flex()
                    .gap_3()
                    .border_t_1()
                    .border_color(self.colors.line)
                    .child(
                        self.button(
                            "cancel-editor",
                            "Cancel",
                            |this, window, cx| {
                                window.blur(cx);
                                this.item_back(cx);
                            },
                            cx,
                        )
                        .flex_1()
                        .min_h(px(52.))
                        .rounded_xl(),
                    )
                    .child(
                        self.primary(
                            "save-item",
                            if self.saving { "Saving…" } else { "Save" },
                            |this, window, cx| {
                                window.blur(cx);
                                this.save_item(Save::Explicit, cx);
                            },
                            cx,
                        )
                        .when(self.saving, |b| b.opacity(0.65))
                        .flex_1()
                        .min_h(px(52.))
                        .rounded_xl(),
                    ),
            );
        }
        let (row, label, copied_label) = page.primary_copy()?;
        let copied = page.copied.is_some_and(|(r, _)| r == row);
        let action = self
            .primary(
                "copy-primary",
                if copied { copied_label } else { label },
                move |this, _, cx| this.use_field(row, true, cx),
                cx,
            )
            .flex_row_reverse()
            .rounded_xl()
            .gap_2()
            .min_h(px(54.))
            .w_full()
            .child(
                svg()
                    .data(if copied {
                        controls::CHECK
                    } else {
                        controls::COPY
                    })
                    .size(px(20.))
                    .text_color(self.colors.bg),
            );
        Some(footer.child(action))
    }

    fn field_label(&self, field: &Field, label: &str) -> Div {
        let icon = match field.id.as_str() {
            "username" => controls::USER,
            "password" => controls::KEY,
            _ => picker::icon(&field.kind),
        };
        div()
            .flex()
            .items_center()
            .gap_2()
            .text_sm()
            .text_color(self.colors.muted)
            .child(
                svg()
                    .data(icon)
                    .size(px(16.))
                    .flex_none()
                    .text_color(self.colors.muted),
            )
            .child(breakable(label))
    }

    fn countdown(&self, left: u64, period: u64) -> Div {
        let track = self.colors.line;
        let ink = if left <= 5 {
            self.colors.red
        } else {
            self.colors.fg
        };
        let seconds = |n| f32::from(u16::try_from(n).unwrap_or(u16::MAX));
        let fraction = seconds(left) / seconds(period.max(1));
        div()
            .relative()
            .flex_none()
            .size(px(36.))
            .flex()
            .items_center()
            .justify_center()
            .text_xs()
            .text_color(ink)
            .child(format!("{left}s"))
            .child(
                gpui::canvas(
                    |_, _, _| (),
                    move |bounds, (), window, _| {
                        for (length, color) in [(1., track), (fraction, ink)] {
                            let mut arc = gpui::PathBuilder::stroke(px(2.));
                            for i in 0..=64_u8 {
                                let angle = std::f32::consts::TAU * length * f32::from(i) / 64.;
                                let p = bounds.center()
                                    + point(px(16. * angle.sin()), px(-16. * angle.cos()));
                                if i == 0 {
                                    arc.move_to(p);
                                } else {
                                    arc.line_to(p);
                                }
                            }
                            if let Ok(path) = arc.build() {
                                window.paint_path(path, color);
                            }
                        }
                    },
                )
                .absolute()
                .inset_0()
                .size_full(),
            )
    }

    fn saved_contents(&self, page: &ItemPage, row: Row, date: Option<&str>) -> Div {
        let section = &page.item.sections[row.0];
        let field = &section.fields[row.1];
        let revealed = page.revealed(row);
        if field.kind == FieldType::Totp {
            match page.code(section, field) {
                Some((code, left, period)) => {
                    let (a, b) = code.split_at(code.len().div_ceil(2));
                    div()
                        .flex()
                        .items_center()
                        .justify_between()
                        .child(
                            div()
                                .text_2xl()
                                .font_weight(FontWeight::SEMIBOLD)
                                .child(format!("{a} {b}")),
                        )
                        .child(self.countdown(left, period))
                }
                None => div().child(if matches!(page.code_state, CodeState::Stale) {
                    "Reopen to refresh codes"
                } else if matches!(page.code_state, CodeState::Fetched(_))
                    && !page
                        .codes
                        .iter()
                        .any(|c| c.section == section.id && c.field == field.id)
                {
                    "Check the setup key"
                } else {
                    "Refreshing code…"
                }),
            }
        } else if let Some(date) = date {
            div().child(date.to_string())
        } else if let Some(value) = revealed {
            div().child(breakable(value))
        } else if let Some(ending) = &field.ending {
            div().child(format!("•••• •••• •••• {ending}"))
        } else if field.concealed {
            div().child("••••••••")
        } else {
            div().child(breakable(&text(field)))
        }
    }

    // Say only what the screen shows. A concealed value stays hidden until it
    // is revealed.
    fn spoken_value(page: &ItemPage, row: Row, date: Option<&str>) -> String {
        let section = &page.item.sections[row.0];
        let field = &section.fields[row.1];
        if field.kind == FieldType::Totp {
            return page
                .code(section, field)
                .map_or_else(|| "not ready".to_owned(), |(code, _, _)| code.to_string());
        }
        if let Some(date) = date {
            return date.to_owned();
        }
        match (page.revealed(row), &field.ending) {
            (Some(value), _) => value.to_string(),
            (None, Some(ending)) => format!("ending in {ending}"),
            (None, None) if field.concealed => "hidden".to_owned(),
            (None, None) => text(field).to_string(),
        }
    }

    fn saved_field(
        &self,
        page: &ItemPage,
        row: Row,
        date: Option<&str>,
        cx: &mut Context<Self>,
    ) -> Div {
        let section = &page.item.sections[row.0];
        let field = &section.fields[row.1];
        let label = if date.is_some() {
            "Expiry date"
        } else {
            field.label.as_str()
        };
        let actions = self.saved_actions(page, row, field, label, cx);
        let contents = self.saved_contents(page, row, date);
        let spoken = Self::spoken_value(page, row, date);
        // Keep the hold recognizer off the reveal, open and copy buttons.
        let value = div()
            .id(row.key("value"))
            .role(Role::Label)
            .aria_label(format!("{label}, {spoken}"))
            .flex()
            .flex_col()
            .flex_1()
            .min_w_0()
            .justify_center()
            .overflow_hidden()
            .relative()
            .pl_1()
            .pr_1()
            .py_2()
            .gap_1()
            .when(field.kind == FieldType::Totp, gpui::Styled::pl_4)
            .child(self.field_label(field, label))
            .child(contents)
            .child(Self::hold_action(
                false,
                move |this, cx| this.use_field(row, true, cx),
                cx,
            ));
        div()
            .flex()
            .min_h(px(76.))
            .pr_1()
            .when(field.kind == FieldType::Totp, |d| {
                d.rounded_xl().bg(self.colors.panel)
            })
            .child(value)
            .child(actions)
    }

    fn value_button(
        &self,
        row: Row,
        field: &Field,
        name: &str,
        cx: &mut Context<Self>,
    ) -> Option<Stateful<Div>> {
        // An empty setup key has nothing to show. Offer to paste one instead.
        if field.kind == FieldType::Totp && self.empty_input(&row.key("value"), cx) {
            return Some(self.icon_button(
                row.key("paste"),
                "Paste setup key",
                controls::PASTE,
                move |this, window, cx| this.paste_setup_key(row, window, cx),
                cx,
            ));
        }
        let hidden = !matches!(&self.page, Page::Item(page) if page.revealed(row).is_some());
        field.concealed.then(|| {
            self.icon_button(
                row.key("show"),
                format!("{} {name}", if hidden { "Show" } else { "Hide" }),
                if hidden {
                    controls::EYE
                } else {
                    controls::HIDE
                },
                move |this, _, cx| {
                    if let Page::Item(page) = &mut this.page {
                        page.toggle_reveal(row);
                    }
                    cx.notify();
                },
                cx,
            )
        })
    }

    fn edit_actions(
        &self,
        page: &ItemPage,
        row: Row,
        section: &Section,
        field: &Field,
        compact: bool,
        cx: &mut Context<Self>,
    ) -> Div {
        let removed = page.removed.contains(&row);
        let name = if custom(section, field) {
            type_name(&field.kind)
        } else {
            field.label.as_str()
        };
        let name = if compact && field.kind == FieldType::Totp && name == type_name(&field.kind) {
            "One-time code"
        } else {
            name
        };
        let title = if !removed && custom(section, field) && picker::can_change(field) {
            self.type_button(row, name, cx).into_any_element()
        } else {
            div()
                .flex_1()
                .min_w_0()
                .text_sm()
                .font_weight(FontWeight::SEMIBOLD)
                .flex()
                .gap_2()
                .items_center()
                .child(
                    svg()
                        .data(picker::icon(&field.kind))
                        .flex_none()
                        .size(px(16.))
                        .text_color(self.colors.muted),
                )
                .child(
                    div()
                        .flex()
                        .flex_col()
                        .min_w_0()
                        // The input below already carries this name.
                        .map(|title| {
                            if removed {
                                title.say(format!("{name} removed"))
                            } else {
                                title.child(name.to_string())
                            }
                        })
                        .when_some(self.password_rating(row), gpui::ParentElement::child),
                )
                .into_any_element()
        };
        let mut actions = div().flex().gap_1().items_center().child(title);
        if !removed && let Some(tool) = self.field_tool(row, section, field, compact, cx) {
            actions = actions.child(tool);
        }
        if !removed {
            actions = actions.children(self.value_button(row, field, name, cx));
        }
        actions = actions.child(self.icon_button(
            row.key("remove"),
            format!("{} {}", if removed { "Restore" } else { "Remove" }, name),
            if removed {
                controls::UNDO
            } else {
                controls::MINUS
            },
            move |this, _, cx| {
                if let Page::Item(page) = &mut this.page {
                    if page
                        .validation
                        .as_ref()
                        .is_some_and(|(k, _)| k == &row.key("value"))
                    {
                        page.validation = None;
                    }
                    if removed {
                        page.removed.remove(&row);
                    } else {
                        page.removed.insert(row);
                        page.shown = None;
                        page.generate = None;
                    }
                }
                cx.notify();
            },
            cx,
        ));
        actions
    }

    fn edit_field(
        &mut self,
        row: Row,
        section: &Section,
        field: &Field,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Div {
        let Page::Item(page) = &self.page else {
            return div();
        };
        let removed = page.removed.contains(&row);
        let hidden = field.concealed && page.revealed(row).is_none();
        let compact = window.viewport_size().width < px(360.);
        let actions = self.edit_actions(page, row, section, field, compact, cx);
        let mut block = div()
            .flex()
            .flex_col()
            .when(!compact, |block| block.gap_1().pb_1())
            .child(actions);
        if removed {
            return block;
        }
        if custom(section, field) {
            block = block.child(
                div()
                    .pb(if compact { px(8.) } else { px(4.) })
                    .child(self.input(
                        row.key("label"),
                        &field.label,
                        "Field name (optional)",
                        false,
                        window,
                        cx,
                    )),
            );
        }
        let initial = text(field);
        let placeholder = placeholder(field);
        let input = if initial.contains(['\n', '\r'])
            || matches!(
                field.kind,
                FieldType::Multiline | FieldType::SshKey | FieldType::Address
            )
            || matches!(field.value, Some(Value::Object(_) | Value::Array(_)))
        {
            self.input_multiline(row.key("value"), &initial, placeholder, hidden, window, cx)
        } else {
            self.input(row.key("value"), &initial, placeholder, hidden, window, cx)
        };
        block.child(input)
    }

    fn field_tool(
        &self,
        row: Row,
        section: &Section,
        field: &Field,
        compact: bool,
        cx: &mut Context<Self>,
    ) -> Option<Stateful<Div>> {
        let scan = field.kind == FieldType::Totp;
        let (id, label, short, icon) = if scan {
            ("scan", "Scan QR code", "Scan", controls::SCAN)
        } else if field.kind == FieldType::Concealed
            && (matches!(field.id.as_str(), "password" | "passphrase") || custom(section, field))
        {
            ("generator", "Generate password", "Generate", controls::DICE)
        } else {
            return None;
        };
        let button = self
            .button_surface(
                row.key(id),
                label,
                gpui::Corners::all(0.75),
                move |this, window, cx| {
                    window.blur(cx);
                    if let Page::Item(page) = &mut this.page {
                        page.shown = None;
                        if scan {
                            page.scan = Some(row);
                            native::scan();
                        } else {
                            page.generate = Some((row, None));
                        }
                    }
                },
                cx,
            )
            .bg(self.colors.bg)
            .text_sm()
            .child(svg().data(icon).size(px(19.)).text_color(self.colors.fg))
            .when(!compact, |b| b.gap_1().px_2().child(if scan {short} else if matches!(&self.page, Page::Item(p) if matches!(Creation::layout(p),Some(Creation::Login(_))) && !custom(section,field)) {"Generate password"} else {short}));
        Some(button)
    }

    fn item_identity(
        &mut self,
        item: &Item,
        editing: bool,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Div {
        let kind = crate::items::kind_to_core(item.kind).label();
        let mut screen = div().flex().flex_col().gap_3();
        if editing {
            screen = screen.child(
                div()
                    .flex()
                    .items_center()
                    .gap_3()
                    .child(self.item_tile(item.kind))
                    .child(div().min_w_0().flex_1().child(self.input(
                        "item-title",
                        &item.title,
                        &format!("{kind} name"),
                        false,
                        window,
                        cx,
                    ))),
            );
        } else {
            screen = screen.child(
                div()
                    .flex()
                    .items_center()
                    .gap_3()
                    .pb_3()
                    .child(self.item_tile(item.kind).size(px(58.)).rounded_2xl())
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .min_w_0()
                            .flex_1()
                            .child(
                                div()
                                    .text_2xl()
                                    .when(
                                        window.viewport_size().width < px(360.),
                                        gpui::Styled::text_xl,
                                    )
                                    .when(
                                        window.viewport_size().width >= px(360.)
                                            && item.title.chars().count() <= 14,
                                        gpui::Styled::text_3xl,
                                    )
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .say(breakable(&item.title)),
                            )
                            .child(div().text_sm().text_color(self.colors.muted).say(kind)),
                    )
                    .child(self.icon_button(
                        "favorite-item",
                        if item.favorite {
                            "Remove from favorites"
                        } else {
                            "Add to favorites"
                        },
                        if item.favorite {
                            home::STAR
                        } else {
                            controls::STAR
                        },
                        |this, _, cx| this.favorite_item(cx),
                        cx,
                    )),
            );
        }
        if item.kind == Kind::Card
            && let Page::Item(page) = &self.page
        {
            screen = screen.child(self.card_preview(page, window, cx));
        }
        screen
    }

    pub(super) fn item_screen(&mut self, window: &mut Window, cx: &mut Context<Self>) -> Div {
        let Page::Item(page) = &self.page else {
            return div();
        };
        let item = Rc::clone(&page.item);
        let editing = page.editing;

        let mut screen = div().flex().flex_col().gap_3().w_full();
        let kind = crate::items::kind_to_core(item.kind).label();

        let number = if editing {
            None
        } else {
            page.card_number_row()
        };
        let layout = Creation::layout(page);
        screen = screen.child(if let Some(layout) = layout {
            self.creation_form(layout, &item, window, cx)
        } else {
            self.item_identity(&item, editing, window, cx)
        });

        let date = expiry(&item);
        for (s, section) in item.sections.iter().enumerate() {
            let mut group = div().flex().flex_col();
            let mut previous_code = false;
            let mut count = 0;
            for (f, field) in section.fields.iter().enumerate() {
                let row = Row(s, f);
                if editing {
                    if layout.is_some_and(|layout| layout.includes(row))
                        || matches!(&self.page,Page::Item(p) if p.hidden.contains(&row))
                    {
                        continue;
                    }
                    group = group.child(self.edit_field(row, section, field, window, cx));
                } else if field.filled
                    && Some(row) != number
                    && !date.as_ref().is_some_and(|(_, year, _)| *year == row)
                {
                    let Page::Item(page) = &self.page else {
                        return screen;
                    };
                    let joined = date
                        .as_ref()
                        .filter(|(month, _, _)| *month == row)
                        .map(|(_, _, d)| d.as_str());
                    let code = field.kind == FieldType::Totp;
                    if count > 0 {
                        group = group.child(if previous_code || code {
                            div().h(px(10.))
                        } else {
                            div().h(px(1.)).mx_1().bg(self.colors.line)
                        });
                    }
                    previous_code = code;
                    group = group.child(self.saved_field(page, row, joined, cx));
                } else {
                    continue;
                }
                count += 1;
            }
            if count > 0 {
                if section.label != kind && !section.label.is_empty() && section.id != "notes" {
                    screen = screen.child(
                        div()
                            .pt_2()
                            .font_weight(FontWeight::SEMIBOLD)
                            .say(section.label.clone()),
                    );
                }
                screen = screen.child(group);
            }
        }
        if !editing && !item.passkeys.is_empty() {
            screen = screen.child(self.saved_passkeys(&item));
        }
        if let Some(kept) = kept_from_import(&item) {
            screen = screen.child(self.caption(kept).px_1());
        }
        screen = screen.child(self.add_field_button(editing, cx).self_start());
        if let Page::Item(page) = &self.page
            && !editing
        {
            screen = screen.children(self.recent_access(page, cx)).children(
                self.modified(&item.id)
                    .map(|label| self.caption(label).px_1()),
            );
        }
        screen
    }

    fn recent_access(&self, page: &ItemPage, cx: &mut Context<Self>) -> Option<Div> {
        const FEW: usize = 5;
        let log = page.recent.as_ref().filter(|log| !log.is_empty())?;
        let shown = if page.all_recent { usize::MAX } else { FEW };
        let list = div()
            .flex()
            .flex_col()
            .gap_3()
            .px_1()
            .child(
                div()
                    .pt_2()
                    .font_weight(FontWeight::SEMIBOLD)
                    .say("Recent access"),
            )
            .children(self.recent_rows(log, shown));
        Some(list.when(log.len() > shown, |list| {
            list.child(
                self.button(
                    "all-recent-access",
                    "Show all",
                    |this, _, _| {
                        if let Page::Item(page) = &mut this.page {
                            page.all_recent = true;
                        }
                    },
                    cx,
                )
                .self_start(),
            )
        }))
    }

    // The list is only read again on the way back to it, so a change made here
    // is newer than what it says.
    fn modified(&self, id: &str) -> Option<String> {
        let at = match &self.written {
            Some((written, at)) if written == id => *at,
            _ => self.items.iter().find(|item| item.id == id)?.updated_at?,
        };
        activity::modified_label(at)
    }

    fn saved_passkeys(&self, item: &Item) -> Div {
        let mut group = div().flex().flex_col().px_1().gap_3().child(
            div()
                .pt_2()
                .font_weight(FontWeight::SEMIBOLD)
                .say(if item.passkeys.len() == 1 {
                    "Passkey"
                } else {
                    "Passkeys"
                }),
        );
        for passkey in &item.passkeys {
            group = group.child(
                div()
                    .flex()
                    .flex_col()
                    .min_w_0()
                    .gap_1()
                    .say(breakable(&passkey.site))
                    .children(passkey.account.as_deref().map(|account| {
                        div()
                            .text_sm()
                            .text_color(self.colors.muted)
                            .say(breakable(account))
                    })),
            );
        }
        group.child(
            self.caption(
                "To sign in with a passkey, use a browser paired with FactorSeal Desktop.",
            ),
        )
    }

    fn add_field_button(&self, editing: bool, cx: &mut Context<Self>) -> Stateful<Div> {
        self.button(
            "add-field",
            "Add field",
            move |this, window, cx| {
                if editing {
                    this.pick_field(false, window, cx);
                } else {
                    this.add_from_detail(cx);
                }
            },
            cx,
        )
        .flex_row_reverse()
        .gap_2()
        .bg(gpui::transparent_black())
        .justify_start()
        .px_1()
        .child(
            svg()
                .data(controls::PLUS)
                .size(px(19.))
                .text_color(self.colors.fg),
        )
    }

    fn item_menu_title(&self, page: &ItemPage, cx: &App) -> String {
        if page.generate.is_some() {
            "Generate password".to_owned()
        } else if page.editing {
            let name = self.value("item-title", cx);
            if name.trim().is_empty() {
                "New item".to_owned()
            } else {
                name
            }
        } else {
            page.item.title.clone()
        }
    }

    pub(super) fn item_menu(&self, page: &ItemPage, cx: &mut Context<Self>) -> Stateful<Div> {
        let title = self.item_menu_title(page, cx);
        let mut sheet = div()
            .id("item-menu")
            .max_h(gpui::relative(0.95))
            .overflow_y_scroll()
            .flex()
            .flex_col()
            .w_full()
            .occlude()
            .rounded_t_2xl()
            .bg(self.colors.bg)
            .px_4()
            .pb_4()
            .gap_2()
            .child(self.grip(cx))
            .child(self.action_header(&page.item, &title, page.confirm.is_none(), cx));
        if page.generate.is_some() {
            sheet = sheet.child(self.generator_panel(super::generator::Target::Field, cx));
        } else if let Some(confirm) = &page.confirm {
            sheet = sheet.child(self.confirm_item(page, confirm, cx));
        } else {
            sheet = sheet
                .child(
                    self.button(
                        "favorite-action",
                        if page.item.favorite {
                            "Remove from favorites"
                        } else {
                            "Add to favorites"
                        },
                        |this, _, cx| {
                            this.finish_dismiss(cx);
                            this.favorite_item(cx);
                        },
                        cx,
                    )
                    .flex_row_reverse()
                    .gap_2()
                    .child(
                        svg()
                            .data(controls::STAR)
                            .size(px(19.))
                            .text_color(self.colors.fg),
                    ),
                )
                .child(
                    self.button(
                        "delete-item",
                        "Delete item",
                        |this, _, _| {
                            if let Page::Item(p) = &mut this.page {
                                p.confirm = Some(Confirmation::Delete);
                            }
                        },
                        cx,
                    )
                    .text_color(self.colors.red)
                    .flex_row_reverse()
                    .gap_2()
                    .child(
                        svg()
                            .data(controls::TRASH)
                            .size(px(19.))
                            .text_color(self.colors.red),
                    ),
                );
        }
        self.sheet(sheet, cx)
    }
}

#[cfg(test)]
mod tests {
    use super::{FieldType, ItemPage, REVEAL_TIME, Row, Zeroizing, expiry, scan_message};
    use factorseal::personal::{PersonalSecret, PersonalSecretKind, templates};
    use serde_json::json;

    #[test]
    fn revealing_another_field_hides_the_previous_one() {
        let card = PersonalSecret::template(PersonalSecretKind::Card, "Card".into());
        let mut page = ItemPage::new(crate::items::draft(&card, None), true);
        page.toggle_reveal(Row(0, 1));
        assert!(page.revealed(Row(0, 1)).is_some());
        page.toggle_reveal(Row(0, 4));
        assert!(page.revealed(Row(0, 1)).is_none());
        assert!(page.revealed(Row(0, 4)).is_some());
        page.toggle_reveal(Row(0, 4));
        assert!(page.shown.is_none());
    }

    #[test]
    fn the_preview_expires_in_both_the_editor_and_the_saved_view() {
        let card = PersonalSecret::template(PersonalSecretKind::Card, "Card".into());
        for editing in [true, false] {
            let mut page = ItemPage::new(crate::items::view(&card, None, editing), editing);
            let row = Row(0, 1);
            page.reveal(row, Zeroizing::new("demo".to_owned()));
            assert!(!page.hide_expired());
            page.shown.as_mut().unwrap().at -= REVEAL_TIME;
            assert!(page.hide_expired());
            assert!(page.revealed(row).is_none());
            assert!(!page.hide_expired());
        }
    }

    #[test]
    fn only_a_filled_template_number_moves_to_the_card_footer() {
        let mut card = PersonalSecret::template(PersonalSecretKind::Card, "Test".into());
        let view =
            |card: &PersonalSecret| ItemPage::new(crate::items::view(card, None, false), false);
        assert_eq!(view(&card).card_number_row(), None);
        card.sections[0].fields[1].value = json!("4000000000001111");
        assert_eq!(view(&card).card_number_row(), Some(Row(0, 1)));
        card.sections[0].id = "custom".into();
        assert_eq!(view(&card).card_number_row(), None);
    }

    #[test]
    fn split_card_dates_never_expose_concealed_values() {
        let mut card = PersonalSecret::template(PersonalSecretKind::Card, "Card".into());
        let fields = &mut card.sections[0].fields;
        fields[2].value = json!("8");
        fields[3].value = json!("2029");
        let mut item = crate::items::view(&card, None, false);
        assert_eq!(expiry(&item), Some((Row(0, 2), Row(0, 3), "08/29".into())));
        item.sections[0].fields[3].concealed = true;
        assert_eq!(expiry(&item), None);
        item.sections[0].fields[3].concealed = false;
        item.sections[0].fields[2].value = None;
        assert_eq!(expiry(&item), None);
    }

    #[test]
    fn switching_templates_preserves_filled_fields_and_returns_them_to_their_slots() {
        let page =
            |kind| ItemPage::new(crate::items::draft(&templates::new_item(kind), None), true);
        let mut login = page(PersonalSecretKind::Login);
        login.removed.insert(Row(0, 2));
        let mut note = page(PersonalSecretKind::SecureNote);
        let moves = note.carry_fields(&login, |key| {
            match key {
                "value-0-0" | "value-0-1" | "value-0-2" => "example",
                _ => "",
            }
            .to_string()
            .into()
        });
        assert_eq!(moves.len(), 2);
        let password = moves[1].1;
        let field = &note.item.sections[password.0].fields[password.1];
        assert!(field.concealed);
        assert_eq!(field.label, "Password");
        let mut back = page(PersonalSecretKind::Login);
        let restored = back.carry_fields(&note, |key| {
            for (_, row) in &moves {
                if key == row.key("value") {
                    return "example".to_string().into();
                }
                if key == row.key("label") {
                    return note.item.sections[row.0].fields[row.1].label.clone().into();
                }
            }
            String::new().into()
        });
        assert_eq!(restored, [(moves[0].1, Row(0, 0)), (password, Row(0, 1))]);
    }

    #[test]
    fn a_removed_field_keeps_the_other_input_keys_stable() {
        let item = templates::new_item(PersonalSecretKind::Login);
        let mut page = ItemPage::new(crate::items::draft(&item, None), true);
        page.removed.insert(Row(0, 0));
        page.add(FieldType::Url, true);
        let draft = page
            .draft(|key| {
                match key {
                    "item-title" => "Updated login",
                    "value-0-1" => "generated",
                    "value-0-4" => "https://example.com",
                    _ => "",
                }
                .to_owned()
            })
            .unwrap();
        let saved = crate::items::apply(&draft, None).unwrap();
        let fields = &saved.sections[0].fields;
        assert!(!fields.iter().any(|f| f.id == "username"));
        assert_eq!(fields[0].id, "password");
        assert_eq!(fields[0].text(), Some("generated"));
        assert!(fields[0].is_concealed());
        assert_eq!(fields[3].id, "url-1");
        assert_eq!(fields[3].text(), Some("https://example.com"));
    }

    #[test]
    fn editing_preserves_imported_folder_metadata() {
        let mut item = templates::new_item(PersonalSecretKind::Login);
        item.folder = Some(" Imported label ".into());
        let page = ItemPage::new(crate::items::draft(&item, Some(&[1; 32])), true);
        let draft = page
            .draft(|key| match key {
                "item-title" => "Updated".to_owned(),
                _ => String::new(),
            })
            .unwrap();
        let saved = crate::items::apply(&draft, Some(item)).unwrap();
        assert_eq!(saved.folder.as_deref(), Some(" Imported label "));
    }

    #[test]
    fn draft_round_trip_preserves_structured_values_and_can_clear_notes() {
        let mut item = templates::new_item(PersonalSecretKind::Login);
        item.title = "Name".into();
        item.notes = Some("old note".into());
        item.sections.retain(|s| s.id != "notes");
        let mut draft = crate::items::draft(&item, Some(&[1; 32]));
        draft.sections[0].fields[0].value = Some(json!({"nested": 1}));
        let mut page = ItemPage::new(draft, true);
        page.removed.insert(Row(1, 0));
        let build = |input: &str| {
            page.draft(|key| {
                match key {
                    "item-title" => "Name",
                    "value-0-0" => input,
                    _ => "",
                }
                .to_owned()
            })
        };
        assert!(build("{").is_err());
        let result = build(r#"{"nested":2}"#).unwrap();
        assert!(result.notes.is_none());
        assert_eq!(
            result.sections[0].fields[0].value,
            Some(json!({"nested": 2}))
        );
    }

    #[test]
    fn scanned_names_fill_only_a_new_item() {
        let login = templates::new_item(PersonalSecretKind::Login);
        let new = ItemPage::new(crate::items::draft(&login, None), true);
        let username = super::template_field(&new.item, "username").unwrap().0;
        assert_eq!(
            new.scan_names(Some(" Git\u{202e}Hub "), Some("ada")),
            [
                (
                    "item-title".to_owned(),
                    super::scan_name(Some("Git\u{202e}Hub"))
                ),
                (username.key("value"), "ada".to_owned()),
            ]
        );
        let none = Vec::<(String, String)>::new();
        assert_eq!(new.scan_names(None, Some(" ")), none);

        let saved = ItemPage::new(crate::items::draft(&login, Some(&[1; 32])), true);
        assert_eq!(saved.scan_names(Some("GitHub"), Some("ada")), none);
    }

    #[test]
    fn data_kept_from_an_import_is_named_once() {
        use factorseal::transfer::UnusableData;
        let note = templates::new_item(PersonalSecretKind::SecureNote);
        let mut item = crate::items::draft(&note, None);
        assert_eq!(super::kept_from_import(&item), None);
        item.retained = vec![UnusableData::Passkeys, UnusableData::PasswordHistory];
        assert_eq!(
            super::kept_from_import(&item).unwrap(),
            "Kept from import: passkeys, password history."
        );
        // Usable passkeys already have a list of their own.
        item.passkeys = vec![crate::api::Passkey {
            site: "example.invalid".into(),
            account: None,
        }];
        assert_eq!(
            super::kept_from_import(&item).unwrap(),
            "Kept from import: password history."
        );
    }

    #[test]
    fn a_pasted_setup_key_can_be_a_link_or_a_plain_key() {
        const KEY: &str = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
        let link = format!(" otpauth://totp/GitHub:ada?secret={KEY}&issuer=GitHub\n");
        let (_, issuer, account) = super::setup_key(&link).unwrap();
        assert_eq!(issuer.as_deref(), Some("GitHub"));
        assert_eq!(account.as_deref(), Some("ada"));
        let (value, issuer, _) = super::setup_key(&format!(" {KEY} ")).unwrap();
        assert_eq!(value.as_str(), KEY);
        assert_eq!(issuer, None);
        for other in ["", "https://example.com", "factorseal-sync:abc"] {
            assert!(super::setup_key(other).is_none(), "{other}");
        }
    }

    #[test]
    fn scan_feedback_names_the_account_as_plain_text() {
        assert_eq!(
            scan_message(Some("GitHub"), false),
            "Setup key for GitHub added. Save to keep it."
        );
        assert_eq!(
            scan_message(Some("GitHub"), true),
            "Setup key for GitHub replaced. Save to keep it."
        );
        for unnamed in [None, Some(""), Some("  ")] {
            assert_eq!(
                scan_message(unnamed, false),
                "Setup key added. Save to keep it."
            );
        }
        let long = scan_message(Some(&"é".repeat(200)), false);
        assert_eq!(long.matches('é').count(), 40);
        assert!(!scan_message(Some("Git\u{202e}Hub\n"), false).contains(['\u{202e}', '\n']));
    }
}
