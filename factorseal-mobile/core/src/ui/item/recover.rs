//! Unsaved edits outlive a seal only in locked memory, never on disk.
use super::*;

const KEEP_SECONDS: u64 = 10 * 60;
const TITLE: &str = "item-title";
const PENDING: [&str; 2] = ["pending-label", "pending-value"];

type Input = Entity<SecretInputState>;
type Inputs = HashMap<String, Input>;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Change {
    Text,
    Kind,
    Removal,
}

struct FieldEdit<T> {
    section: (String, String),
    // Names the field. Its saved value never leaves the item.
    field: Field,
    nth: usize,
    custom: bool,
    added: bool,
    change: Change,
    label: Option<T>,
    value: Option<T>,
}

struct Pending<T> {
    picker: picker::FieldPicker,
    kind: FieldType,
    inputs: Vec<(&'static str, T)>,
}

// Only what the user changed. The saved values come from a fresh read.
struct Edits<T> {
    id: String,
    kind: Kind,
    version: Option<String>,
    name: Zeroizing<String>,
    title: Option<T>,
    fields: Vec<FieldEdit<T>>,
    pending: Option<Pending<T>>,
}

enum Unsaved {
    New(Box<ItemPage>, Inputs),
    Changed(Edits<Input>),
}

pub(in crate::ui) struct Parked {
    unsaved: Option<Unsaved>,
    // Wall time, because the monotonic clock stops while a phone sleeps.
    at: u64,
}

impl Parked {
    pub(in crate::ui) fn expire(&mut self, now: u64) {
        if now
            .checked_sub(self.at)
            .is_none_or(|age| age >= KEEP_SECONDS)
        {
            self.unsaved = None;
        }
    }
}

// Saving normalizes setup keys and compact card dates.
fn same_value(kind: &FieldType, typed: &str, saved: &str) -> bool {
    typed == saved
        || match kind {
            FieldType::Totp => factorseal::personal::totp::stored(typed)
                .is_some_and(|stored| stored.as_str() == saved),
            FieldType::MonthYear => creation::compact_expiry(typed).as_deref() == Some(saved),
            _ => false,
        }
}

fn field_name<'a>(label: &'a str, kind: &FieldType) -> &'a str {
    let label = label.trim();
    if label.is_empty() {
        type_name(kind)
    } else {
        label
    }
}

impl<T> Edits<T> {
    fn collect(
        page: &mut ItemPage,
        changed: impl Fn(&str) -> bool,
        mut take: impl FnMut(&str) -> Option<T>,
    ) -> Self {
        let mut take = |key: &str| changed(key).then(|| take(key)).flatten();
        let title = take(TITLE);
        let mut seen = HashMap::new();
        let mut fields = Vec::new();
        for (row, section, field) in rows(&page.item) {
            let count = seen.entry((&section.id, &field.id)).or_insert(0_usize);
            let nth = *count;
            *count += 1;
            if page.hidden.contains(&row) {
                continue;
            }
            let change = if page.removed.contains(&row) {
                Change::Removal
            } else if page.original.contains_key(&row) {
                Change::Kind
            } else {
                Change::Text
            };
            let removed = change == Change::Removal;
            let custom = custom(section, field);
            let label = (!removed && custom)
                .then(|| take(&row.key("label")))
                .flatten();
            let value = (!removed).then(|| take(&row.key("value"))).flatten();
            if change == Change::Text && label.is_none() && value.is_none() {
                continue;
            }
            let mut name = empty_field(field.id.clone(), &field.label, field.kind.clone());
            name.concealed = field.concealed;
            fields.push(FieldEdit {
                section: (section.id.clone(), section.label.clone()),
                field: name,
                nth,
                custom,
                added: page.added.contains(&row),
                change,
                label,
                value,
            });
        }
        let pending = page.pending_field.take().and_then(|kind| {
            Some(Pending {
                picker: page.picker.take()?,
                kind,
                inputs: PENDING
                    .into_iter()
                    .filter_map(|key| Some((key, take(key)?)))
                    .collect(),
            })
        });
        Self {
            id: page.item.id.clone(),
            kind: page.item.kind,
            version: page.item.version.clone(),
            name: Zeroizing::new(page.item.title.clone()),
            title,
            fields,
            pending,
        }
    }

    // The item may have changed since. Match IDs, never positions, and leave
    // out edits that are already saved.
    fn apply(
        self,
        page: &mut ItemPage,
        read: impl Fn(&T) -> Zeroizing<String>,
    ) -> HashMap<String, T> {
        let mut inputs = HashMap::new();
        if let Some(title) = self.title
            && read(&title).trim() != page.item.title
        {
            inputs.insert(TITLE.to_owned(), title);
        }
        for edit in self.fields {
            let value = edit.value.as_ref().map(&read);
            let found = rows(&page.item)
                .filter(|(_, section, field)| {
                    section.id == edit.section.0 && field.id == edit.field.id
                })
                .nth(edit.nth)
                .filter(|(_, _, field)| {
                    // Two devices can give different new fields the same ID.
                    let numbered = edit.custom || field.id.starts_with("url-");
                    !(edit.added && numbered && field.filled)
                        || value
                            .as_ref()
                            .is_some_and(|value| same_value(&field.kind, value, &text(field)))
                })
                .map(|(row, _, field)| (row, field.filled));
            if edit.change == Change::Removal {
                if let Some((row, true)) = found {
                    page.removed.insert(row);
                }
                continue;
            }
            let row = if let Some((row, _)) = found {
                if edit.change == Change::Kind {
                    page.retype(row, &edit.field);
                }
                row
            } else {
                if value.as_ref().is_none_or(|value| value.is_empty()) {
                    continue;
                }
                let Some(row) = page.append_edit(&edit.section, &edit.field, edit.custom) else {
                    continue;
                };
                row
            };
            let field = &page.item.sections[row.0].fields[row.1];
            let value = edit.value.filter(|_| {
                value.is_some_and(|value| !same_value(&field.kind, &value, &text(field)))
            });
            let label = edit.label.filter(|label| {
                field_name(&read(label), &field.kind) != field_name(&field.label, &field.kind)
            });
            if (value.is_some() || label.is_some()) && page.hidden.remove(&row) && edit.added {
                page.added.insert(row);
            }
            inputs.extend(value.map(|input| (row.key("value"), input)));
            inputs.extend(label.map(|input| (row.key("label"), input)));
        }
        page.focus = None;
        if let Some(pending) = self.pending {
            page.picker = Some(pending.picker);
            page.pending_field = Some(pending.kind);
            inputs.extend(
                pending
                    .inputs
                    .into_iter()
                    .map(|(key, input)| (key.to_owned(), input)),
            );
        }
        inputs
    }
}

impl ItemPage {
    // The text an input starts from. A restored editor creates inputs lazily.
    pub(super) fn saved_text(&self, key: &str) -> Zeroizing<String> {
        if key == TITLE {
            return Zeroizing::new(self.item.title.clone());
        }
        rows(&self.item)
            .find_map(|(row, _, field)| {
                if key == row.key("value") {
                    Some(text(field))
                } else {
                    (key == row.key("label")).then(|| Zeroizing::new(field.label.clone()))
                }
            })
            .unwrap_or_default()
    }

    fn retype(&mut self, row: Row, wanted: &Field) {
        let Some(item) = Rc::get_mut(&mut self.item) else {
            return;
        };
        let field = &mut item.sections[row.0].fields[row.1];
        if !picker::can_change(field)
            || (field.kind == wanted.kind && field.concealed == wanted.concealed)
        {
            return;
        }
        self.original
            .insert(row, (field.kind.clone(), field.concealed));
        field.kind = wanted.kind.clone();
        field.concealed = wanted.concealed;
    }

    fn append_edit(
        &mut self,
        section: &(String, String),
        wanted: &Field,
        custom: bool,
    ) -> Option<Row> {
        let taken = rows(&self.item)
            .any(|(_, other, f)| f.id == wanted.id && (custom || other.id == section.0));
        let id = if taken {
            self.free_id(if wanted.id.starts_with("url-") {
                "url"
            } else {
                "custom"
            })
        } else {
            wanted.id.clone()
        };
        // The original imported type left with the deleted field.
        let kind = match &wanted.kind {
            FieldType::Unknown => FieldType::Text,
            kind => kind.clone(),
        };
        let mut field = empty_field(id, &wanted.label, kind);
        field.concealed = wanted.concealed;
        self.append(&section.0, &section.1, field)
    }

    fn has_edits(&self) -> bool {
        !self.removed.is_empty() || !self.original.is_empty()
    }

    // Keep the typed text only. Open sheets, scores and scroll belong to the
    // session that just ended.
    fn settle(&mut self) {
        self.list_scroll = None;
        self.detail_scroll = None;
        self.activity = None;
        self.confirm = None;
        self.shown = None;
        self.scan = None;
        self.generate = None;
        self.rating = None;
        self.rating_job = None;
        self.changing = None;
        self.make_visible = None;
        self.focus = None;
        self.validation = None;
        if self.pending_field.is_none() {
            self.picker = None;
        }
    }
}

impl Mobile {
    fn changed_inputs(&self, page: &ItemPage, cx: &App) -> HashSet<String> {
        self.inputs
            .iter()
            .filter(|(key, input)| {
                let input = input.read(cx);
                key.as_str() != "search"
                    && !input.allocation_failed()
                    && input.value() != page.saved_text(key)
            })
            .map(|(key, _)| key.clone())
            .collect()
    }

    pub(in crate::ui) fn park_edits(&mut self, cx: &App) {
        let Page::Item(page) = &self.page else {
            return;
        };
        if !page.editing {
            return;
        }
        let changed = self.changed_inputs(page, cx);
        let pending =
            page.pending_field.is_some() && PENDING.iter().any(|key| changed.contains(*key));
        if !pending && !self.item_changed(page, cx) {
            return;
        }
        let Page::Item(mut page) = std::mem::replace(&mut self.page, Page::Starting) else {
            return;
        };
        let mut inputs = std::mem::take(&mut self.inputs);
        let unsaved = if page.item.version.is_none() {
            inputs.remove("search");
            page.settle();
            Unsaved::New(page, inputs)
        } else {
            Unsaved::Changed(Edits::collect(
                &mut page,
                |key| changed.contains(key),
                |key| inputs.remove(key),
            ))
        };
        self.parked = Some(Parked {
            unsaved: Some(unsaved),
            at: factorseal::personal::totp::unix_now(),
        });
    }

    // Runs once the unsealed list is loaded. The edits stay parked until a
    // fresh copy arrives, so another seal or a failed read cannot drop them.
    pub(in crate::ui) fn restore_edits(&mut self, cx: &mut Context<Self>) -> bool {
        if !matches!(self.page, Page::Home) {
            return false;
        }
        let Some(parked) = &mut self.parked else {
            return false;
        };
        parked.expire(factorseal::personal::totp::unix_now());
        let (id, kind) = match &parked.unsaved {
            None => {
                self.parked = None;
                self.message("Unsaved edits were cleared after 10 minutes.");
                return false;
            }
            Some(Unsaved::New(page, _)) => (page.item.id.clone(), None),
            Some(Unsaved::Changed(edits)) => (edits.id.clone(), Some(edits.kind)),
        };
        let request = if self.items.iter().any(|item| item.id == id) {
            Request::Edit { id }
        } else if let Some(kind) = kind {
            Request::Template { kind }
        } else {
            if let Some(Unsaved::New(page, inputs)) =
                self.parked.take().and_then(|parked| parked.unsaved)
            {
                self.show_edits(page, inputs, cx);
            }
            return true;
        };
        self.request(request, cx, |this, response, _, cx| {
            if let Response::Draft { item } = response
                && let Some(unsaved) = this.parked.take().and_then(|parked| parked.unsaved)
            {
                this.reapply(unsaved, item, cx);
            }
        });
        true
    }

    fn reapply(&mut self, unsaved: Unsaved, item: Item, cx: &mut Context<Self>) {
        let edits = match unsaved {
            Unsaved::Changed(edits) => edits,
            // The save finished while the vault was sealing.
            Unsaved::New(mut page, mut inputs) => {
                let mut edits = Edits::collect(&mut page, |_| true, |key| inputs.remove(key));
                for edit in &mut edits.fields {
                    edit.added = false;
                }
                edits
            }
        };
        let deleted = item.version.is_none();
        let outdated = edits.version.is_some() && edits.version != item.version;
        let id = item.id.clone();
        let mut page = ItemPage::new(item, true);
        if deleted && let Some(item) = Rc::get_mut(&mut page.item) {
            item.title.clone_from(&edits.name);
        }
        let inputs = edits.apply(&mut page, |input| input.read(cx).value());
        if inputs.is_empty() && !page.has_edits() {
            if deleted {
                self.message("That item is no longer available.");
            } else {
                self.open_item(id, cx);
            }
            return;
        }
        if !deleted {
            page.detail_scroll = Some(ScrollHandle::new());
        }
        self.show_edits(Box::new(page), inputs, cx);
        if deleted {
            self.message("This item was deleted. Your edits are in a new item.");
        } else if outdated {
            self.message("This item changed. Review it before saving.");
        }
        if deleted || outdated {
            // The save before a timeout must not decide this for the user.
            self.save_attempt = Some(self.last_input);
        }
    }

    fn show_edits(&mut self, page: Box<ItemPage>, inputs: Inputs, cx: &mut Context<Self>) {
        self.clear_page_inputs();
        self.inputs.extend(inputs);
        self.resume_item = None;
        self.keyboard_anchor = None;
        self.scroll = ScrollHandle::new();
        self.page = Page::Item(page);
        let typed: Vec<_> = self.inputs.values().cloned().collect();
        for input in typed {
            self.rate_login_password(&input, cx);
        }
        cx.notify();
    }

    // A slow save leaves the fields editable. Reopen the saved item only if
    // nothing was typed after the draft was sent.
    pub(super) fn finish_save(&mut self, id: String, changed: bool, cx: &mut Context<Self>) {
        let request = Request::Item { id: id.clone() };
        self.request(request, cx, move |this, response, window, cx| {
            let Response::Item { item } = response else {
                return;
            };
            if this.edited.is_empty() {
                this.show_item(item, false, window, cx);
                this.undo = changed.then(|| (Undo::Edit, Instant::now()));
                this.tick_item(cx);
                return;
            }
            this.request(Request::Edit { id }, cx, |this, response, _, cx| {
                if let Response::Draft { item } = response {
                    this.keep_editing(item, cx);
                }
            });
        });
    }

    fn keep_editing(&mut self, item: Item, cx: &mut Context<Self>) {
        let edited = std::mem::take(&mut self.edited);
        let Page::Item(old) = &mut self.page else {
            return;
        };
        let changed: HashSet<_> = self
            .inputs
            .iter()
            .filter(|(_, input)| edited.contains(&input.entity_id()))
            .map(|(key, _)| key.clone())
            .collect();
        let inputs = &mut self.inputs;
        let mut edits = Edits::collect(old, |key| changed.contains(key), |key| inputs.remove(key));
        for edit in &mut edits.fields {
            edit.added = false;
        }
        let id = item.id.clone();
        let mut next = ItemPage::new(item, true);
        next.list_scroll = old.list_scroll.take();
        next.activity = old.activity.take();
        next.detail_scroll = old
            .detail_scroll
            .take()
            .or_else(|| Some(ScrollHandle::new()));
        let typed = edits.apply(&mut next, |input| input.read(cx).value());
        let unchanged = typed.is_empty() && !next.has_edits();
        self.clear_page_inputs();
        self.inputs.extend(typed);
        self.page = Page::Item(Box::new(next));
        if unchanged {
            self.open_item(id, cx);
        } else {
            self.message("Saved without your last edits. Save again to keep them.");
        }
        cx.notify();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use factorseal::personal::{PersonalSecret, PersonalSecretKind, templates};

    fn login(username: &str, password: &str) -> PersonalSecret {
        let mut login = PersonalSecret::login("Mail".into(), "https://example.invalid", username);
        login.set_password(password);
        login
    }

    fn editor(login: &PersonalSecret, version: u8) -> ItemPage {
        ItemPage::new(crate::items::draft(login, Some(&[version; 32])), true)
    }

    fn row(page: &ItemPage, id: &str) -> Row {
        rows(&page.item).find(|(_, _, f)| f.id == id).unwrap().0
    }

    fn collect(page: &mut ItemPage, typed: &[(String, &str)]) -> Edits<String> {
        let mut typed: HashMap<_, _> = typed
            .iter()
            .map(|(key, value)| (key.clone(), (*value).to_owned()))
            .collect();
        let changed: HashSet<_> = typed.keys().cloned().collect();
        Edits::collect(page, |key| changed.contains(key), |key| typed.remove(key))
    }

    fn apply(edits: Edits<String>, page: &mut ItemPage) -> HashMap<String, String> {
        edits.apply(page, |text| Zeroizing::new(text.clone()))
    }

    fn add_custom(page: &mut ItemPage) -> Row {
        page.add(FieldType::Text, false);
        rows(&page.item)
            .last()
            .map(|(row, _, _)| row)
            .into_iter()
            .chain(
                rows(&page.item)
                    .filter(|(_, s, _)| s.id == "custom")
                    .map(|(row, _, _)| row),
            )
            .last()
            .unwrap()
    }

    #[test]
    fn an_edit_lands_on_a_newer_copy_without_undoing_other_changes() {
        let mut old = editor(&login("ada", "old"), 1);
        let username = row(&old, "username");
        let edits = collect(&mut old, &[(username.key("value"), "grace")]);
        let mut fresh = editor(&login("ada", "rotated"), 2);
        let inputs = apply(edits, &mut fresh);
        let target = row(&fresh, "username").key("value");
        assert_eq!(inputs, HashMap::from([(target, "grace".to_owned())]));
        assert_eq!(
            &*text(template_field(&fresh.item, "password").unwrap().2),
            "rotated"
        );
        assert!(!fresh.has_edits());
    }

    #[test]
    fn parked_edits_hold_no_saved_values() {
        let mut old = editor(&login("ada", "old"), 1);
        let title = collect(&mut old, &[(TITLE.to_owned(), "Work mail")]);
        assert!(title.fields.is_empty());
        let mut old = editor(&login("ada", "old"), 1);
        let password = row(&old, "password");
        old.removed.insert(password);
        let edits = collect(&mut old, &[]);
        assert!(edits.fields.iter().all(|edit| edit.field.value.is_none()));
    }

    #[test]
    fn a_save_that_finished_during_the_seal_leaves_nothing_to_restore() {
        let mut old = editor(&login("ada", "old"), 1);
        let password = row(&old, "password").key("value");
        let edits = collect(&mut old, &[(password, "new"), (TITLE.to_owned(), " Mail ")]);
        let mut fresh = editor(&login("ada", "new"), 2);
        assert!(apply(edits, &mut fresh).is_empty());
        assert!(!fresh.has_edits());
    }

    #[test]
    fn removals_return_only_for_fields_that_still_hold_a_value() {
        for (password, kept) in [("old", true), ("", false)] {
            let mut old = editor(&login("ada", "old"), 1);
            let target = row(&old, "password");
            old.removed.insert(target);
            let edits = collect(&mut old, &[]);
            let mut fresh = editor(&login("ada", password), 2);
            assert!(apply(edits, &mut fresh).is_empty());
            assert_eq!(fresh.has_edits(), kept);
        }
    }

    #[test]
    fn a_new_field_never_replaces_one_added_on_another_device() {
        let saved = login("ada", "old");
        let mut old = editor(&saved, 1);
        let added = add_custom(&mut old);
        let edits = collect(
            &mut old,
            &[(added.key("label"), "PIN"), (added.key("value"), "1234")],
        );
        let mut fresh = editor(&saved, 2);
        let theirs = add_custom(&mut fresh);
        let field = &mut Rc::get_mut(&mut fresh.item).unwrap().sections[theirs.0].fields[theirs.1];
        field.value = Some(Value::String("theirs".into()));
        field.filled = true;
        fresh.added.clear();
        let inputs = apply(edits, &mut fresh);
        assert!(!inputs.contains_key(&theirs.key("value")));
        let ours = Row(theirs.0, theirs.1 + 1);
        assert_eq!(inputs[&ours.key("label")], "PIN");
        assert_eq!(inputs[&ours.key("value")], "1234");
        let ids: HashSet<_> = rows(&fresh.item).map(|(_, _, f)| f.id.as_str()).collect();
        assert_eq!(ids.len(), rows(&fresh.item).count());
    }

    #[test]
    fn a_type_change_is_reapplied_and_still_reviewed() {
        let mut old = editor(&login("ada", "old"), 1);
        let target = row(&old, "username");
        old.retype(target, &empty_field(String::new(), "", FieldType::Url));
        let edits = collect(&mut old, &[]);
        let mut fresh = editor(&login("ada", "old"), 2);
        assert!(apply(edits, &mut fresh).is_empty());
        assert_eq!(fresh.original[&target], (FieldType::Text, false));
        assert_eq!(
            fresh.item.sections[target.0].fields[target.1].kind,
            FieldType::Url
        );
    }

    #[test]
    fn edits_to_a_deleted_item_move_to_a_new_one() {
        let mut old = editor(&login("ada", "old"), 1);
        let password = row(&old, "password").key("value");
        let edits = collect(&mut old, &[(password, "new")]);
        let template = templates::new_item(PersonalSecretKind::Login);
        let mut fresh = ItemPage::new(crate::items::draft(&template, None), true);
        let inputs = apply(edits, &mut fresh);
        assert_eq!(inputs[&row(&fresh, "password").key("value")], "new");
    }

    #[test]
    fn an_unfinished_field_returns_to_its_sheet() {
        let mut old = editor(&login("ada", "old"), 1);
        old.pending_field = Some(FieldType::Text);
        old.picker = Some(picker::FieldPicker::custom());
        let edits = collect(&mut old, &[("pending-value".to_owned(), "half")]);
        let mut fresh = editor(&login("ada", "old"), 1);
        let inputs = apply(edits, &mut fresh);
        assert_eq!(inputs["pending-value"], "half");
        assert!(fresh.picker.is_some());
        assert!(matches!(fresh.pending_field, Some(FieldType::Text)));
    }

    #[test]
    fn normalized_values_are_not_reported_as_edits() {
        assert!(same_value(&FieldType::MonthYear, "0829", "08/29"));
        assert!(!same_value(&FieldType::Text, "0829", "08/29"));
        assert!(!same_value(&FieldType::MonthYear, "0929", "08/29"));
    }

    #[test]
    fn parked_edits_expire_by_wall_time() {
        for (now, kept) in [(1_000, true), (1_599, true), (1_600, false), (999, false)] {
            let page = editor(&login("ada", "old"), 1);
            let mut parked = Parked {
                unsaved: Some(Unsaved::New(Box::new(page), HashMap::new())),
                at: 1_000,
            };
            parked.expire(now);
            assert_eq!(parked.unsaved.is_some(), kept, "at {now}");
        }
    }
}
