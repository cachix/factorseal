//! Review irreversible changes without retaining a second copy of the draft.
use super::*;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Save {
    Explicit,
    Confirmed,
    Copy,
    Timeout,
}

#[derive(Debug, PartialEq, Eq)]
pub(super) enum Confirmation {
    Delete,
    Discard,
    Conflict {
        missing: bool,
    },
    Change {
        removed: Vec<Row>,
        replaced: Vec<Row>,
        links: Vec<String>,
    },
}

impl ItemPage {
    fn new_links(&self, draft: &Draft) -> Vec<String> {
        use crate::autofill::linked_destination;
        let fields = || draft.sections.iter().flat_map(|section| &section.fields);
        if draft.kind != Kind::Login
            || !fields().any(|field| field.id == "password" && field.filled)
        {
            return Vec::new();
        }
        // Type changes are applied to the editor immediately. Compare against
        // the saved type so changing a text field to a URL is reviewed too.
        let mut known: HashSet<_> = rows(&self.item)
            .filter(|(row, _, field)| {
                let kind = self.original.get(row).map_or(&field.kind, |(kind, _)| kind);
                *kind == FieldType::Url && !self.added.contains(row)
            })
            .filter_map(|(_, _, field)| field.value.as_ref()?.as_str())
            .filter_map(linked_destination)
            .collect();
        fields()
            .filter(|field| field.kind == FieldType::Url && !field.concealed)
            .filter_map(|field| field.value.as_ref()?.as_str())
            .filter_map(linked_destination)
            .filter(|address| known.insert(address.clone()))
            .collect()
    }

    // Match stable section and field IDs, not positions in the filtered draft.
    // A removed row shifts every subsequent index. Never show secret values.
    pub(super) fn review(&self, draft: &Draft) -> Option<Confirmation> {
        self.item.version.as_ref()?;
        let after: HashMap<_, _> = draft
            .sections
            .iter()
            .flat_map(|section| {
                section
                    .fields
                    .iter()
                    .map(move |field| ((&section.id, &field.id), field))
            })
            .collect();
        let mut removed = Vec::new();
        let mut replaced = Vec::new();
        for (row, section, field) in rows(&self.item).filter(|(_, _, f)| f.filled) {
            let Some(saved) = after.get(&(&section.id, &field.id)).filter(|f| f.filled) else {
                removed.push(row);
                continue;
            };
            // A change of label or a correction to a note is an ordinary edit.
            // Replacing an existing password, key or code is not.
            let protected = self
                .original
                .get(&row)
                .map_or(field.concealed, |(_, hidden)| *hidden);
            if protected && field.kind != FieldType::Multiline && saved.value != field.value {
                replaced.push(row);
            }
        }
        let links = self.new_links(draft);
        (!removed.is_empty() || !replaced.is_empty() || !links.is_empty()).then_some(
            Confirmation::Change {
                removed,
                replaced,
                links,
            },
        )
    }

    fn changed_fields(&self, changed: &[Row]) -> String {
        changed
            .iter()
            .map(|row| {
                let field = &self.item.sections[row.0].fields[row.1];
                if field.label.is_empty() {
                    type_name(&field.kind).to_lowercase()
                } else if custom(&self.item.sections[row.0], field) {
                    format!("“{}”", activity::visible_text(&field.label))
                } else {
                    field.label.to_lowercase()
                }
            })
            .collect::<Vec<_>>()
            .join(", ")
    }
}

// Give the new item an independent ID and no expected version. The original
// cannot be overwritten, even if it changes again while the sheet is open.
pub(super) fn as_copy(mut draft: Draft) -> Request {
    let kind = crate::items::kind_to_core(draft.kind);
    draft
        .id
        .clone_from(&factorseal::personal::PersonalSecret::new(kind, String::new()).id);
    draft.title.push_str(" (copy)");
    Request::Save {
        item: draft,
        version: None,
    }
}

impl Confirmation {
    fn labels(&self, page: &ItemPage) -> (String, &'static str, &'static str) {
        match self {
            Confirmation::Conflict { missing } => (
                if *missing {
                    "This item was deleted while you were editing."
                } else {
                    "This item changed while you were editing."
                }
                .to_owned(),
                "Save a copy",
                "Keep editing",
            ),
            Confirmation::Discard => (
                "Discard unsaved changes?".to_owned(),
                "Discard changes",
                "Keep editing",
            ),
            Confirmation::Delete => (
                match page.item.passkeys.len() {
                    0 => "Delete this item from the vault?",
                    1 => "Delete this login and its passkey?",
                    _ => "Delete this login and its passkeys?",
                }
                .to_owned(),
                "Delete item",
                "Cancel",
            ),
            Confirmation::Change { links, .. } if !links.is_empty() => (
                "Link this login for Autofill?".to_owned(),
                "Link and save",
                "Keep editing",
            ),
            Confirmation::Change {
                removed, replaced, ..
            } if replaced.is_empty() => (
                format!("Remove {} from this item?", page.changed_fields(removed)),
                "Remove and save",
                "Keep editing",
            ),
            Confirmation::Change {
                removed, replaced, ..
            } if removed.is_empty() => (
                format!("Replace the saved {}?", page.changed_fields(replaced)),
                "Replace and save",
                "Keep editing",
            ),
            Confirmation::Change { .. } => (
                "Change saved values?".to_owned(),
                "Save changes",
                "Keep editing",
            ),
        }
    }
}

impl Mobile {
    pub(in crate::ui) fn save_conflict(&mut self, missing: bool) {
        if let Page::Item(page) = &mut self.page {
            page.shown = None;
            page.confirm = Some(Confirmation::Conflict { missing });
            self.notice = None;
        }
    }

    pub(super) fn confirm_item(
        &self,
        page: &ItemPage,
        confirm: &Confirmation,
        cx: &mut Context<Self>,
    ) -> Div {
        let mut body = div().flex().flex_col().gap_2();
        let (question, action, cancel) = confirm.labels(page);
        body = body.child(
            div()
                .py_2()
                .font_weight(FontWeight::SEMIBOLD)
                .child(breakable(&question)),
        );
        if matches!(confirm, Confirmation::Delete) && !page.item.passkeys.is_empty() {
            body = body.child(self.caption("You cannot undo this.").pb_2());
        }
        if matches!(confirm, Confirmation::Conflict { missing: false })
            && !page.item.passkeys.is_empty()
        {
            body = body.child(
                self.caption(
                    "Save the fields in this editor as a separate item? Passkeys stay with the original login.",
                )
                .pb_2(),
            );
        } else if matches!(confirm, Confirmation::Conflict { .. }) {
            body = body.child(
                self.caption("Save the fields in this editor as a separate item?")
                    .pb_2(),
            );
        }
        if let Confirmation::Change {
            removed,
            replaced,
            links,
        } = confirm
        {
            for address in links {
                body = body.child(div().pb_1().child(breakable(address)));
            }
            if !links.is_empty() || (!removed.is_empty() && !replaced.is_empty()) {
                for (verb, fields) in [("Remove", removed), ("Replace", replaced)] {
                    if fields.is_empty() {
                        continue;
                    }
                    body = body.child(div().pb_1().child(breakable(&format!(
                        "{verb}: {}",
                        page.changed_fields(fields)
                    ))));
                }
            }
            if page.item.kind == Kind::Login
                && replaced
                    .iter()
                    .any(|row| page.item.sections[row.0].fields[row.1].id == "password")
            {
                body = body.child(
                    self.caption("This changes the password in FactorSeal, not on the website.")
                        .pb_2(),
                );
            }
        }
        body.child(
            self.button(
                "confirm-item",
                action,
                |this, _, cx| {
                    let Page::Item(page) = &this.page else { return };
                    match &page.confirm {
                        Some(Confirmation::Conflict { .. }) => this.save_item(Save::Copy, cx),
                        Some(Confirmation::Change { .. }) => this.save_item(Save::Confirmed, cx),
                        Some(Confirmation::Delete) => {
                            this.finish_dismiss(cx);
                            this.delete_item(cx);
                        }
                        Some(Confirmation::Discard) => {
                            this.finish_dismiss(cx);
                            this.leave_item(cx);
                        }
                        None => {}
                    }
                },
                cx,
            )
            .map(|b| {
                if matches!(confirm, Confirmation::Conflict { .. })
                    || matches!(confirm, Confirmation::Change { removed, replaced, .. } if removed.is_empty() && replaced.is_empty()) {
                    b.bg(self.colors.fg).text_color(self.colors.bg)
                } else {
                    b.text_color(self.colors.red)
                }
            })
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
}

#[cfg(test)]
mod tests {
    use super::*;
    use factorseal::personal::PersonalSecret;

    fn existing() -> ItemPage {
        let mut login = PersonalSecret::login("Mail".into(), "https://example.invalid", "ada");
        login.set_password("old");
        ItemPage::new(crate::items::draft(&login, Some(&[1; 32])), true)
    }
    fn edit(page: &ItemPage, username: &str, password: &str) -> Draft {
        page.draft(|key| {
            if key == "item-title" {
                return "Revised name".into();
            }
            for (row, _, field) in rows(&page.item) {
                if key == row.key("value") {
                    return match field.id.as_str() {
                        "username" => username.into(),
                        "password" => password.into(),
                        _ => text(field).to_string(),
                    };
                }
            }
            String::new()
        })
        .unwrap()
    }

    #[test]
    fn deleting_a_login_names_the_passkeys_that_go_with_it() {
        let mut page = existing();
        let question = |page: &ItemPage| Confirmation::Delete.labels(page).0;
        assert_eq!(question(&page), "Delete this item from the vault?");
        let item = std::rc::Rc::get_mut(&mut page.item).unwrap();
        for account in [Some("ada".to_owned()), None] {
            item.passkeys.push(crate::api::Passkey {
                site: "example.invalid".into(),
                account,
            });
        }
        assert_eq!(question(&page), "Delete this login and its passkeys?");
    }

    #[test]
    fn a_conflict_copy_never_reuses_the_id_or_version() {
        let page = existing();
        let Request::Save { item, version } = as_copy(edit(&page, "changed", "new")) else {
            panic!("expected save request");
        };
        assert_ne!(item.id, page.item.id);
        assert!(version.is_none());
        assert_eq!(item.title, "Revised name (copy)");
        let copy = crate::items::apply(&item, None).unwrap();
        assert_eq!(copy.login_credentials(), Some(("changed", "new")));
    }

    #[test]
    fn an_imported_field_keeps_its_type_in_an_independent_copy() {
        use factorseal::personal::{PersonalField, PersonalFieldType};
        let mut login = PersonalSecret::login("Mail".into(), "https://example.invalid", "ada");
        let custom_type = PersonalFieldType::Unknown("legacy-label".into());
        let mut extra = PersonalField::new("extra", "Recovery", custom_type.clone(), "sample");
        extra.concealed = true;
        login.sections[0].fields.push(extra);
        let original = crate::items::draft(&login, Some(&[1; 32]));
        assert!(
            !serde_json::to_string(&original)
                .unwrap()
                .contains("legacy-label")
        );
        let page = ItemPage::new(original, true);
        let Request::Save { item, .. } = as_copy(edit(&page, "changed", "new")) else {
            panic!("expected save request")
        };
        let copy = crate::items::apply(&item, None).unwrap();
        let field = copy.sections[0].fields.last().unwrap();
        assert_eq!(field.field_type, custom_type);
        assert!(field.concealed);
        assert_eq!(field.text(), Some("sample"));
    }

    fn website(page: &ItemPage, value: &str) -> Result<Draft, (String, String)> {
        page.draft(|key| {
            if key == "item-title" {
                return "Mail".to_owned();
            }
            rows(&page.item)
                .find(|(row, _, _)| key == row.key("value"))
                .map(|(_, _, field)| {
                    if field.id == "url-0" {
                        value.to_owned()
                    } else {
                        text(field).to_string()
                    }
                })
                .unwrap_or_default()
        })
    }

    #[test]
    fn review_grants_only_the_exact_new_autofill_destination() {
        let page = existing();
        for value in [
            "https://EXAMPLE.invalid:443/account?id=2",
            "http://other.invalid",
            "https://user:pass@other.invalid",
            "androidapp://not-an-app",
        ] {
            assert_eq!(page.review(&website(&page, value).unwrap()), None);
        }
        for (value, destination) in [
            (
                "https://EXAMPLE.invalid:8443/path?token=private#key",
                "https://example.invalid:8443",
            ),
            ("https://sub.example.invalid", "https://sub.example.invalid"),
            (
                "androidapp://org.example.app",
                "androidapp://org.example.app",
            ),
        ] {
            assert_eq!(
                page.review(&website(&page, value).unwrap()),
                Some(Confirmation::Change {
                    removed: vec![],
                    replaced: vec![],
                    links: vec![destination.into()],
                })
            );
        }
    }

    #[test]
    fn changing_a_text_field_to_a_url_requires_a_link_decision() {
        let mut page = existing();
        let row = rows(&page.item)
            .find(|(_, _, f)| f.id == "url-0")
            .unwrap()
            .0;
        page.original.insert(row, (FieldType::Text, false));
        let draft = edit(&page, "ada", "new");
        assert_eq!(
            page.review(&draft),
            Some(Confirmation::Change {
                removed: vec![],
                replaced: vec![Row(0, 1)],
                links: vec!["https://example.invalid".to_owned()]
            })
        );
    }

    #[test]
    fn a_concealed_url_cannot_leak_into_a_link_prompt() {
        let mut page = existing();
        let row = rows(&page.item)
            .find(|(_, _, f)| f.id == "url-0")
            .unwrap()
            .0;
        Rc::get_mut(&mut page.item).unwrap().sections[row.0].fields[row.1].concealed = true;
        assert_eq!(page.review(&edit(&page, "ada", "old")), None);
        assert!(website(&page, "https://hidden.invalid").is_err());
    }

    #[test]
    fn replacement_and_clearing_are_distinct_from_ordinary_edits() {
        let page = existing();
        assert_eq!(page.review(&edit(&page, "updated", "old")), None);
        assert_eq!(
            page.review(&edit(&page, "ada", "new")),
            Some(Confirmation::Change {
                removed: vec![],
                replaced: vec![Row(0, 1)],
                links: vec![],
            })
        );
        assert_eq!(
            page.review(&edit(&page, "ada", "")),
            Some(Confirmation::Change {
                removed: vec![Row(0, 1)],
                replaced: vec![],
                links: vec![],
            })
        );
    }

    #[test]
    fn removing_a_row_does_not_turn_following_fields_into_replacements() {
        let mut page = existing();
        page.removed.insert(Row(0, 0));
        assert_eq!(
            page.review(&edit(&page, "ada", "old")),
            Some(Confirmation::Change {
                removed: vec![Row(0, 0)],
                replaced: vec![],
                links: vec![],
            })
        );
        page.removed.clear();
        assert_eq!(page.review(&edit(&page, "ada", "old")), None);
    }
}
