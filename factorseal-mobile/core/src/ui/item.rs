//! Keep read-only views redacted. Editing is an explicit, versioned request.
use super::*;
mod picker;
use picker::type_name;
use serde_json::Value;
use std::collections::{HashMap, HashSet};
use std::rc::Rc;
use std::time::Instant;

mod card;
mod creation;
use creation::Creation;

// Rows keep their index until Save, even after Remove or Undo.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
struct Row(usize, usize);

impl Row {
    fn key(self, name: &str) -> String {
        format!("{name}-{}-{}", self.0, self.1)
    }
}

pub(super) struct ItemPage {
    item: Rc<Item>,
    list_scroll: Option<ScrollHandle>,
    pub(super) editing: bool,
    pub(super) confirm: bool,
    removed: HashSet<Row>,
    shown: HashMap<Row, Zeroizing<String>>,
    scan: Option<Row>,
    // The target row and its preview. Dropping either zeroizes the password.
    generate: Option<(Row, Option<super::generator::Preview>)>,
    codes: Vec<Code>,
    fetched: Option<Instant>,
    copied: Option<(Row, Instant)>,
    pub(super) adding_field: bool,
    pub(super) pending_field: Option<FieldType>,
    hidden: HashSet<Row>,
    added: HashSet<Row>,
    changing: Option<Row>,
    make_visible: Option<FieldType>,
    original: HashMap<Row, (FieldType, bool)>,
    template_ids: HashMap<Row, String>,
    pub(super) focus: Option<String>,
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

fn visible(field: &Field) -> Option<&str> {
    (!field.concealed)
        .then_some(field.value.as_ref()?.as_str()?.trim())
        .filter(|s| !s.is_empty())
}

fn expiry(item: &Item) -> Option<(Row, Row, String)> {
    if item.kind != Kind::Card {
        return None;
    }
    let find = |id: &str| {
        rows(item).find_map(|(row, _, field)| (field.id == id).then_some((row, visible(field)?)))
    };
    let (month, m) = find("expMonth")?;
    let (year, y) = find("expYear")?;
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
    fn toggle_reveal(&mut self, row: Row) {
        if self.shown.remove(&row).is_none() {
            self.shown.insert(row, Zeroizing::new(String::new()));
        }
    }

    pub(super) fn has_actions(&self) -> bool {
        self.confirm || self.generate.is_some()
    }

    pub(super) fn dismiss_actions(&mut self) {
        self.adding_field = false;
        self.pending_field = None;
        self.confirm = false;
        self.generate = None;
    }

    pub(super) fn follow_generator(&mut self, options: factorseal::personal::generator::Options) {
        if let Some((_, preview)) = &mut self.generate {
            super::generator::Preview::follow(preview, options);
        }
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
            added: HashSet::new(),
            changing: None,
            make_visible: None,
            original: HashMap::new(),
            template_ids: HashMap::new(),
            focus: None,
            item: Rc::new(item),
            list_scroll: None,
            editing,
            confirm: false,
            removed: HashSet::new(),
            shown: HashMap::new(),
            scan: None,
            generate: None,
            codes: Vec::new(),
            fetched: None,
            copied: None,
            adding_field: false,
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

    fn add(&mut self, kind: FieldType, website: bool) {
        let item = &self.item;

        let (section, label, prefix) = if website {
            ("account", "Login", "url")
        } else {
            ("custom", "Custom fields", "custom")
        };
        let id = (0..=rows(item).count())
            .map(|i| format!("{prefix}-{i}"))
            .find(|id| !rows(item).any(|(_, _, f)| f.id == *id))
            .unwrap();
        let name = match kind {
            FieldType::Url if website => "Website",
            _ => "",
        };
        self.append(section, label, empty_field(id, name, kind));
    }

    fn append(&mut self, section: &str, label: &str, field: Field) {
        let Some(item) = Rc::get_mut(&mut self.item) else {
            return;
        };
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
        self.adding_field = false;
    }

    fn code(&self, section: &Section, field: &Field) -> Option<(&str, u64, u64)> {
        let elapsed = self.fetched?.elapsed().as_secs();
        let code = self
            .codes
            .iter()
            .find(|c| c.section == section.id && c.field == field.id)?;
        let left = code.remaining.saturating_sub(elapsed);
        (left > 0).then_some((&code.value.0, left, code.period))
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
                let present = !input.is_empty();
                if self.added.contains(&row) && !present {
                    return Err((
                        row.key("value"),
                        format!("Enter a value for {label} or remove the field."),
                    ));
                }
                if field.kind == FieldType::Totp
                    && present
                    && (text(field) != input || self.original.contains_key(&row))
                    && factorseal::personal::totp::stored(&input).is_none()
                {
                    return Err((
                        row.key("value"),
                        "Check the setup key or scan a QR code.".into(),
                    ));
                }
                filled |= present;
                let parsed = if text(field) == input {
                    field.value.clone()
                } else if matches!(field.value, Some(Value::Array(_) | Value::Object(_))) {
                    Some(serde_json::from_str(&input).map_err(|_| {
                        (row.key("value"), format!("Enter valid JSON for {label}."))
                    })?)
                } else {
                    Some(Value::String(input.to_string()))
                };
                fields.push(Field {
                    id: field.id.clone(),
                    label,
                    kind: field.kind.clone(),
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

impl Mobile {
    // A round trip through detail or edit keeps the filtered list in place.
    fn show_item(
        &mut self,
        item: Item,
        editing: bool,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let mut next = ItemPage::new(item, editing);
        next.list_scroll = match &self.page {
            Page::Home => Some(self.scroll.clone()),
            Page::Item(page) => page.list_scroll.clone(),
            _ => None,
        };
        window.blur(cx);
        self.inputs
            .retain(|key, _| key == "search" && next.list_scroll.is_some());
        self.keyboard_anchor = None;
        self.scroll = ScrollHandle::new();
        self.page = Page::Item(Box::new(next));
        cx.notify();
    }

    fn return_to_list(&mut self, cx: &mut Context<Self>) {
        let Page::Item(page) = &mut self.page else {
            return;
        };
        let scroll = page.list_scroll.take();
        let search = self.inputs.remove("search");
        let offset = self.home_offset;
        self.home(cx);
        if let Some(scroll) = scroll {
            self.page_id = std::mem::discriminant(&self.page);
            self.scroll = scroll;
            self.home_offset = offset;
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
            && (self.value("item-title", cx) != page.item.title
                || !page.removed.is_empty()
                || !page.original.is_empty()
                || rows(&page.item)
                    .filter(|(r, _, _)| !page.hidden.contains(r))
                    .any(|(row, section, field)| {
                        Zeroizing::new(self.value(&row.key("value"), cx)) != text(field)
                            || (custom(section, field)
                                && self.value(&row.key("label"), cx) != field.label)
                    }))
    }

    // Give a valid edit one chance to finish before the deadline. A lock
    // notification always takes priority, even if storage is still busy.
    pub(super) fn save_before_timeout(&mut self, cx: &mut Context<Self>) -> bool {
        let Page::Item(page) = &self.page else {
            return false;
        };
        if !page.editing
            || self.save_attempt == Some(self.last_input)
            || page.confirm
            || page.make_visible.is_some()
            || !self.inputs.contains_key("item-title")
        {
            return false;
        }
        let lease = self.active_lease;
        let near_limit = self.opened.elapsed().as_secs() + 15 >= lease.maximum_seconds
            || self.last_input.elapsed().as_secs() + 3 >= lease.idle_seconds
            || self
                .status
                .as_ref()
                .and_then(|s| s.absolute_deadline)
                .is_some_and(|deadline| deadline <= factorseal::personal::totp::unix_now() + 15);
        if !near_limit || !self.item_changed(page, cx) {
            return false;
        }
        self.save_attempt = Some(self.last_input);
        self.save_item(cx);
        self.busy
    }

    fn save_item(&mut self, cx: &mut Context<Self>) {
        let Page::Item(page) = &self.page else { return };
        if self
            .inputs
            .iter()
            .any(|(key, input)| key != "search" && input.read(cx).allocation_failed())
        {
            self.message("An input could not be stored securely. Nothing was saved.");
            return;
        }
        let version = page.item.version.clone();
        let item = match page.draft(|key| self.value(key, cx)) {
            Ok(item) => item,
            Err((key, message)) => {
                if let Page::Item(page) = &mut self.page
                    && !key.is_empty()
                {
                    page.focus = Some(key);
                }
                self.message(message);
                cx.notify();
                return;
            }
        };
        self.request(
            Request::Save { item, version },
            cx,
            |this, response, _, cx| {
                if let Response::Saved { id, .. } = response {
                    this.open_item(id, cx);
                }
            },
        );
    }

    pub(super) fn item_back(&mut self, cx: &mut Context<Self>) {
        let Page::Item(page) = &self.page else { return };
        if page.adding_field {
            if let Page::Item(page) = &mut self.page {
                page.adding_field = false;
            }
            cx.notify();
            return;
        }
        if self.item_changed(page, cx) || page.confirm {
            if let Page::Item(page) = &mut self.page {
                page.confirm = !page.confirm;
                page.generate = None;
            }
            cx.notify();
        } else {
            self.leave_item(cx);
        }
    }

    fn leave_item(&mut self, cx: &mut Context<Self>) {
        let Page::Item(page) = &self.page else { return };
        if page.editing && page.item.version.is_some() {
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
        self.request(Request::Delete { id, version }, cx, |this, _, _, cx| {
            this.return_to_list(cx);
            this.notice = None;
            this.undo_delete = Some(Instant::now());
        });
    }

    pub(super) fn item_scan(
        &mut self,
        value: Zeroizing<String>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let Page::Item(page) = &mut self.page else {
            return;
        };
        if let Some(row) = page.scan.take().filter(|row| !page.removed.contains(row)) {
            self.set_value(&row.key("value"), &value, window, cx);
            drop(value);
            self.message("Setup key added. Save to keep it.");
            cx.notify();
        }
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
        if page.editing || !rows(&page.item).any(|(_, _, f)| f.filled && f.kind == FieldType::Totp)
        {
            return;
        }
        if let Some(at) = page.fetched {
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
        self.request(Request::Codes { id }, cx, |this, response, _, cx| {
            if let (Page::Item(page), Response::Codes { codes }) = (&mut this.page, response) {
                page.codes = codes;
                page.fetched = Some(Instant::now());
                cx.notify();
            }
        });
    }

    fn copy_field(&mut self, row: Row, text: &str) {
        if self.try_copy(text)
            && let Page::Item(page) = &mut self.page
        {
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
            if let Some((code, _, _)) = page.code(section, field) {
                let value = Zeroizing::new(code.to_owned());
                self.copy_field(row, &value);
            } else {
                self.message("Wait for the next code.");
            }
            cx.notify();
            return;
        }
        if copy
            && let Some((month, _, date)) = expiry(&page.item)
            && row == month
        {
            self.copy_field(row, &date);
            return;
        }
        if !copy && page.shown.remove(&row).is_some() {
            cx.notify();
            return;
        }
        let request = Request::Reveal {
            id: page.item.id.clone(),
            section: section.id.clone(),
            field: field.id.clone(),
        };
        self.request(request, cx, move |this, response, _, cx| {
            if let Response::Value { value } = response {
                if copy {
                    this.copy_field(row, &value.0);
                } else if let Page::Item(page) = &mut this.page {
                    page.shown.insert(row, value.0);
                }
                cx.notify();
            }
        });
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
                this.open_item(id, cx);
            }
        });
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
                    this.pick_field(w, cx);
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
                    Self::show_picker,
                    cx,
                )
                .bg(gpui::transparent_black())
                .flex_shrink(1.)
                .gap_2()
                .min_w_0()
                .px_1()
                .font_weight(FontWeight::SEMIBOLD)
                .child(div().min_w_0().truncate().child(title))
                .child(
                    svg()
                        .data(controls::DOWN)
                        .size(px(18.))
                        .flex_none()
                        .text_color(self.colors.muted),
                )
                .into_any_element()
            } else {
                div().child("Edit item").into_any_element()
            };
            bar = bar
                .min_h(px(48.))
                .text_xl()
                .font_weight(FontWeight::SEMIBOLD)
                .child(title);
        } else {
            bar = bar
                .child(self.icon_button(
                    "back-item",
                    "Back to vault",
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
                |this, _, _| this.menu = Some(Menu::Item),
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

    fn confirm_item(&self, editing: bool, cx: &mut Context<Self>) -> Div {
        let (question, action, cancel) = if editing {
            (
                "Discard unsaved changes?",
                "Discard changes",
                "Keep editing",
            )
        } else {
            ("Delete this item from the vault?", "Delete item", "Cancel")
        };
        div()
            .flex()
            .flex_col()
            .gap_2()
            .child(
                div()
                    .py_2()
                    .font_weight(FontWeight::SEMIBOLD)
                    .child(question),
            )
            .child(
                self.button(
                    "confirm-item",
                    action,
                    move |this, _, cx| {
                        this.finish_dismiss(cx);
                        if editing {
                            this.leave_item(cx);
                        } else {
                            this.delete_item(cx);
                        }
                    },
                    cx,
                )
                .text_color(self.colors.red)
                .rounded_xl(),
            )
            .child(
                self.button(
                    "keep-item",
                    cancel,
                    |this, _, cx| this.dismiss_sheet(cx),
                    cx,
                )
                .bg(self.colors.bg),
            )
    }

    fn password_choices(&self, row: Row, cx: &mut Context<Self>) -> Div {
        let replacing = self
            .inputs
            .get(&row.key("value"))
            .is_some_and(|input| !input.read(cx).value().is_empty());
        div()
            .flex()
            .flex_col()
            .gap_2()
            .when(replacing, |panel| {
                panel.child(
                    div()
                        .text_sm()
                        .text_color(self.colors.muted)
                        .child("Using it replaces the current value."),
                )
            })
            .child(self.generator_panel(super::generator::Target::Field, cx))
    }

    fn saved_actions(
        &self,
        page: &ItemPage,
        row: Row,
        field: &Field,
        label: &str,
        cx: &mut Context<Self>,
    ) -> Div {
        let revealed = page.shown.get(&row);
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
                        self.primary("save-item", "Save", |this, _, cx| this.save_item(cx), cx)
                            .flex_1()
                            .min_h(px(52.))
                            .rounded_xl(),
                    ),
            );
        }
        if page.item.kind != Kind::Login {
            return None;
        }
        let (row, _, _) = rows(&page.item)
            .find(|(_, _, field)| field.id == "password" && field.filled && field.concealed)?;
        let copied = page.copied.is_some_and(|(r, _)| r == row);
        let action = self
            .primary(
                "copy-login-password",
                if copied {
                    "Password copied"
                } else {
                    "Copy password"
                },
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
            .child(label.to_owned())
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
        let revealed = page.shown.get(&row);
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
                None => div().child(
                    if page.fetched.is_some()
                        && !page
                            .codes
                            .iter()
                            .any(|c| c.section == section.id && c.field == field.id)
                    {
                        "Check the setup key"
                    } else {
                        "Refreshing code…"
                    },
                ),
            }
        } else if let Some(date) = date {
            div().child(date.to_string())
        } else if let Some(value) = revealed {
            div().child(value.to_string())
        } else if let Some(ending) = &field.ending {
            div().child(format!("•••• •••• •••• {ending}"))
        } else if field.concealed {
            div().child("••••••••")
        } else {
            div().child(text(field).to_string())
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
        let revealed = page.shown.get(&row);
        let label = if date.is_some() {
            "Expiry date"
        } else {
            field.label.as_str()
        };
        let actions = self.saved_actions(page, row, field, label, cx);
        let contents = self.saved_contents(page, row, date);
        // Keep the hold recognizer off the reveal, open and copy buttons.
        let number = page.item.kind == Kind::Card
            && field.id == "number"
            && !custom(section, field)
            && field.concealed;
        let value = div()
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
            .when(number, |d| d.child(self.contact(cx)))
            .child(self.field_label(field, label))
            .child(contents)
            .child(Self::hold_action(
                false,
                move |this, cx| this.use_field(row, true, cx),
                cx,
            ));
        let value = if number {
            value
                .id(row.key("number"))
                .role(Role::Button)
                .aria_label(if revealed.is_some() {
                    "Hide card number"
                } else {
                    "Show card number"
                })
                .on_click(cx.listener(move |this, _, _, cx| {
                    if !this.busy && this.epoch == EPOCH.load(Ordering::Acquire) {
                        this.use_field(row, false, cx);
                    }
                }))
                .into_any_element()
        } else {
            value.into_any_element()
        };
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
        let hidden = field.concealed && !page.shown.contains_key(&row);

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
                .child(if removed {
                    format!("{name} removed")
                } else {
                    name.to_string()
                })
                .into_any_element()
        };
        let mut actions = div().flex().gap_1().items_center().child(title);
        if !removed && let Some(tool) = self.field_tool(row, section, field, compact, cx) {
            actions = actions.child(tool);
        }
        if field.concealed && !removed {
            actions = actions.child(self.icon_button(
                row.key("show"),
                if hidden { "Show" } else { "Hide" },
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
            ));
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
                    if removed {
                        page.removed.remove(&row);
                    } else {
                        page.removed.insert(row);
                        page.shown.remove(&row);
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
        let hidden = field.concealed && !page.shown.contains_key(&row);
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
            && (field.id == "password" || custom(section, field))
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
                                    .truncate()
                                    .text_2xl()
                                    .when(item.title.chars().count() <= 14, gpui::Styled::text_3xl)
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .child(item.title.clone()),
                            )
                            .child(div().text_sm().text_color(self.colors.muted).child(kind)),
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
                } else if field.filled && !date.as_ref().is_some_and(|(_, year, _)| *year == row) {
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
                            .child(section.label.clone()),
                    );
                }
                screen = screen.child(group);
            }
        }
        if !item.retained.is_empty() {
            screen = screen.child(div().text_sm().text_color(self.colors.muted).child(
                "This item includes additional imported data. FactorSeal keeps it when you save.",
            ));
        }
        screen.child(self.add_field_button(editing, cx).self_start())
    }

    fn add_field_button(&self, editing: bool, cx: &mut Context<Self>) -> Stateful<Div> {
        self.button(
            "add-field",
            "Add field",
            move |this, window, cx| {
                if editing {
                    this.pick_field(window, cx);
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
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap_3()
                    .child(self.item_tile(page.item.kind))
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .truncate()
                            .text_lg()
                            .font_weight(FontWeight::SEMIBOLD)
                            .child(title),
                    )
                    .child(self.icon_button(
                        "dismiss",
                        "Close actions",
                        controls::CLOSE,
                        |this, _, cx| this.dismiss_sheet(cx),
                        cx,
                    )),
            );
        if let Some((row, _)) = &page.generate {
            sheet = sheet.child(self.password_choices(*row, cx));
        } else if page.confirm {
            sheet = sheet.child(self.confirm_item(page.editing, cx));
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
                                p.confirm = true;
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
    use super::{FieldType, ItemPage, Row, expiry};
    use factorseal::personal::{PersonalSecret, PersonalSecretKind, templates};
    use serde_json::json;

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
}
