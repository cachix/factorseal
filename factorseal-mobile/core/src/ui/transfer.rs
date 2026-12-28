//! Transfers reuse the core's import review. Filtering and sorting only change
//! displayed indices so each choice always refers to its original record.
use super::*;
use data_encoding::BASE64;
use factorseal::transfer::{
    MAX_TRANSFER_FILE_BYTES, UnusableData,
    import_plan::{ImportChange, ImportChoice, ImportSummary},
};

const FORMAT_OPTIONS: [(Format, &str); 5] = [
    (Format::CxfAge, "Encrypted CXF"),
    (Format::BitwardenJson, "Bitwarden JSON"),
    (Format::OnePasswordCsv, "1Password CSV"),
    (Format::KeePassCsv, "KeePass CSV"),
    (Format::OnePasswordPux, "1Password 1PUX"),
];
const PAGE_SIZE: usize = 20;

fn format_icon(format: Format) -> &'static [u8] {
    match format {
        Format::CxfAge => controls::LOCK,
        Format::FactorSeal => controls::MARK,
        Format::BitwardenJson => include_bytes!("../../../../assets/brands/bitwarden.svg"),
        Format::OnePasswordCsv | Format::OnePasswordPux => {
            include_bytes!("../../../../assets/brands/1password.svg")
        }
        Format::KeePassCsv => include_bytes!("../../../../assets/brands/keepassxc.svg"),
    }
}

fn direction_format(format: Format, import: bool) -> Format {
    if !import && format == Format::OnePasswordPux {
        Format::OnePasswordCsv
    } else {
        format
    }
}

enum Pick {
    Key,
    Import(Option<TransferKey>),
}

pub(super) struct Transfer {
    pub(super) reveal: Option<&'static str>,
    format: Format,
    import: bool,
    use_key: bool,
    key: Option<Secret>,
    plaintext: bool,
    pending: Option<Pick>,
    review: Option<Review>,
    summary: Option<ImportSummary>,
}

impl Transfer {
    pub(super) fn returns_to_settings(&self) -> bool {
        self.review.is_none()
    }

    pub(super) fn new(backup: bool) -> Self {
        Self {
            reveal: None,
            format: if backup {
                Format::FactorSeal
            } else {
                Format::CxfAge
            },
            import: false,
            use_key: false,
            key: None,
            plaintext: false,
            pending: None,
            review: None,
            summary: None,
        }
    }

    fn key(
        &mut self,
        passphrase: Zeroizing<String>,
        confirm: &str,
    ) -> Result<Option<TransferKey>, &'static str> {
        match self.format {
            Format::CxfAge if self.use_key => self
                .key
                .take()
                .map(|key| Some(TransferKey::KeyFile(key)))
                .ok_or("Choose a key file first."),
            Format::CxfAge | Format::FactorSeal => {
                if passphrase.is_empty() {
                    return Err("Enter a passphrase.");
                }
                if !self.import && passphrase.as_str() != confirm {
                    return Err("The passphrases differ.");
                }
                Ok(Some(TransferKey::Passphrase(Secret(passphrase))))
            }
            Format::OnePasswordPux if !self.import => Err("1PUX files can only be imported."),
            _ if !self.import && !self.plaintext => {
                Err("Confirm that you understand the file will contain readable secrets.")
            }
            _ => Ok(None),
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Group {
    New,
    Changed,
    Current,
}

impl Group {
    fn of(item: &ImportItem) -> Self {
        if !item.existing {
            Self::New
        } else if item.changes.is_empty() {
            Self::Current
        } else {
            Self::Changed
        }
    }

    fn choice(self) -> ImportChoice {
        match self {
            Self::New => ImportChoice::Add,
            Self::Changed => ImportChoice::Replace,
            Self::Current => ImportChoice::Skip,
        }
    }
}

struct Details {
    item: usize,
    comparisons: Vec<ImportComparison>,
    revealed: Option<usize>,
}

struct Review {
    id: u64,
    items: Vec<ImportItem>,
    order: Vec<usize>,
    choices: Vec<ImportChoice>,
    details: Option<Details>,
    shown: [usize; 3],
}

impl Review {
    fn new(id: u64, items: Vec<ImportItem>) -> Self {
        let mut order: Vec<_> = (0..items.len()).collect();
        order.sort_by_cached_key(|&i| items[i].title.to_lowercase());
        let choices = items
            .iter()
            .map(|i| {
                if i.existing {
                    ImportChoice::Skip
                } else {
                    ImportChoice::Add
                }
            })
            .collect();
        Self {
            id,
            items,
            order,
            choices,
            details: None,
            shown: [PAGE_SIZE, PAGE_SIZE, 0],
        }
    }

    fn matches(&self, group: Group, query: &str) -> Vec<usize> {
        self.order
            .iter()
            .copied()
            .filter(|&index| {
                let item = &self.items[index];
                Group::of(item) == group
                    && (query.is_empty()
                        || [
                            Some(&item.title),
                            item.username.as_ref(),
                            item.website.as_ref(),
                        ]
                        .into_iter()
                        .flatten()
                        .any(|s| s.to_lowercase().contains(query)))
            })
            .collect()
    }

    fn select(&mut self, indices: &[usize], selected: bool) {
        for &i in indices {
            self.choices[i] = if selected {
                Group::of(&self.items[i]).choice()
            } else {
                ImportChoice::Skip
            };
        }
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
        ImportChange::Source => "Source data",
        ImportChange::Passkeys => "Passkeys",
        ImportChange::Field(label) => label,
        ImportChange::OtherFields => "Other fields",
    }
}

fn retained_label(value: UnusableData) -> &'static str {
    match value {
        UnusableData::Passkeys => "passkeys",
        UnusableData::PasswordHistory => "password history",
        UnusableData::WebsiteMatching => "website matching rules",
        UnusableData::PasswordReprompt => "password prompts",
        UnusableData::FieldTypes => "field types",
        UnusableData::Other => "other data",
    }
}

fn comparison_text(value: &ImportValue) -> String {
    let text = value.value.as_ref().map_or(
        if value.filled {
            "••••••"
        } else {
            "Empty"
        },
        |v| v.0.as_str(),
    );
    match &value.context {
        Some(context) => format!("{text} ({context})"),
        None => text.to_owned(),
    }
}

impl Mobile {
    pub(super) fn transfer_back(&mut self, cx: &mut Context<Self>) {
        let Page::Transfer(page) = &mut self.page else {
            return;
        };
        if let Some(review) = page.review.take() {
            self.clear_inputs();
            self.scroll = ScrollHandle::new();
            self.request(
                Request::ImportCancel { review: review.id },
                cx,
                |_, _, _, cx| cx.notify(),
            );
        } else {
            self.clear_inputs();
            self.page = Page::More;
            cx.notify();
        }
    }

    fn transfer_start(&mut self, cx: &mut Context<Self>) {
        let passphrase = Zeroizing::new(self.value("archive-passphrase", cx));
        let confirm = Zeroizing::new(self.value("archive-confirm", cx));
        let Page::Transfer(page) = &mut self.page else {
            return;
        };
        let key = match page.key(passphrase, &confirm) {
            Ok(key) => key,
            Err(error) => {
                self.message(error);
                return;
            }
        };
        if page.import {
            page.pending = Some(Pick::Import(key));
            self.clear_inputs();
            native::pick_file();
        } else {
            let format = page.format;
            page.plaintext = false;
            self.clear_inputs();
            self.request(
                Request::Export { format, key },
                cx,
                |this, response, _, _| {
                    if let Response::File { name, data } = response {
                        let Ok(bytes) = BASE64.decode(data.0.as_bytes()).map(Zeroizing::new) else {
                            this.message("Could not read the export.");
                            return;
                        };
                        if !native::save_file(&name, &bytes) {
                            this.message("Could not open the file saver.");
                        }
                    }
                },
            );
        }
    }

    pub(super) fn transfer_file(&mut self, data: Zeroizing<Vec<u8>>, cx: &mut Context<Self>) {
        let Page::Transfer(page) = &mut self.page else {
            return;
        };
        let Some(pending) = page.pending.take() else {
            return;
        };
        if data.is_empty() || data.len() as u64 > MAX_TRANSFER_FILE_BYTES {
            self.message("Choose a readable, nonempty file up to 256 MB.");
            return;
        }
        match pending {
            Pick::Key => {
                if let Ok(key) = std::str::from_utf8(&data) {
                    page.key = Some(Secret(Zeroizing::new(key.to_owned())));
                    cx.notify();
                } else {
                    self.message("The key file must be UTF-8 text.");
                }
            }
            Pick::Import(key) => {
                let file = Secret(Zeroizing::new(BASE64.encode(&data)));
                drop(data);
                let format = page.format;
                self.request(
                    Request::Import { format, file, key },
                    cx,
                    |this, response, _, cx| {
                        if let (Page::Transfer(page), Response::ImportReview { review, items }) =
                            (&mut this.page, response)
                        {
                            page.review = Some(Review::new(review, items));
                            this.scroll = ScrollHandle::new();
                            cx.notify();
                        }
                    },
                );
            }
        }
    }

    fn import_commit(&mut self, cx: &mut Context<Self>) {
        let Page::Transfer(page) = &mut self.page else {
            return;
        };
        // The core consumes the review even if the vault changed while reviewing.
        let Some(review) = page.review.take() else {
            return;
        };
        self.clear_inputs();
        self.scroll = ScrollHandle::new();
        let request = Request::ImportCommit {
            review: review.id,
            choices: review.choices,
        };
        self.request(request, cx, |this, response, _, cx| {
            if let Page::Transfer(page) = &mut this.page
                && let Response::Imported {
                    added,
                    replaced,
                    kept,
                    skipped,
                    preserved,
                } = response
            {
                page.summary = Some(ImportSummary {
                    added,
                    replaced,
                    skipped,
                    kept_existing: kept,
                    preserved_only: preserved,
                });
                cx.notify();
            }
        });
    }

    fn import_summary(&self, summary: ImportSummary, backup: bool, cx: &mut Context<Self>) -> Div {
        let mut counts = div()
            .flex()
            .flex_col()
            .rounded_xl()
            .bg(self.colors.panel)
            .px_4()
            .py_2();
        for (label, count) in [
            ("Added", summary.added),
            ("Replaced", summary.replaced),
            ("Kept existing", summary.kept_existing),
            ("Skipped", summary.skipped),
            ("Preserved for export only", summary.preserved_only),
        ] {
            counts = counts.child(
                div()
                    .flex()
                    .items_center()
                    .justify_between()
                    .gap_2()
                    .py_2()
                    .child(div().flex_1().child(label))
                    .child(
                        div()
                            .font_weight(FontWeight::SEMIBOLD)
                            .child(count.to_string()),
                    ),
            );
        }
        let body =
            div()
                .flex()
                .flex_col()
                .gap_3()
                .child(
                    div()
                        .flex()
                        .items_center()
                        .gap_3()
                        .pb_2()
                        .child(self.symbol_tile(controls::CHECK))
                        .child(div().text_xl().font_weight(FontWeight::SEMIBOLD).child(
                            if backup {
                                "Restore complete"
                            } else {
                                "Import complete"
                            },
                        )),
                )
                .child(counts.mb_2());
        body.child(self.primary("done", "View vault", |this, _, cx| this.home(cx), cx))
            .child(self.button(
                "another",
                if backup {
                    "Restore another"
                } else {
                    "Import another"
                },
                |this, _, cx| {
                    if let Page::Transfer(page) = &mut this.page {
                        page.summary = None;
                        cx.notify();
                    }
                },
                cx,
            ))
    }

    fn review_mut(&mut self) -> Option<&mut Review> {
        let Page::Transfer(page) = &mut self.page else {
            return None;
        };
        page.review.as_mut()
    }

    fn compare(&mut self, item: usize, reveal: Option<usize>, cx: &mut Context<Self>) {
        let Some(review) = self.review_mut() else {
            return;
        };
        let id = review.id;
        let previous = review.details.take();
        if reveal.is_none() && previous.as_ref().is_some_and(|d| d.item == item) {
            cx.notify();
            return;
        }
        let revealed = reveal
            .filter(|row| !previous.is_some_and(|d| d.item == item && d.revealed == Some(*row)));
        let request = Request::ImportDetails {
            review: id,
            item,
            revealed: revealed.into_iter().collect(),
        };
        self.request(request, cx, move |this, response, _, cx| {
            if let (Some(review), Response::ImportDetails { comparisons }) =
                (this.review_mut().filter(|r| r.id == id), response)
            {
                review.details = Some(Details {
                    item,
                    comparisons,
                    revealed,
                });
                cx.notify();
            }
        });
    }

    pub(super) fn format_picker(&self, page: &Transfer, cx: &mut Context<Self>) -> Stateful<Div> {
        let mut sheet = div()
            .id("formats")
            .flex()
            .flex_col()
            .occlude()
            .w_full()
            .max_h(gpui::relative(0.9))
            .overflow_y_scroll()
            .bg(self.colors.bg)
            .rounded_t_2xl()
            .px_4()
            .pb_4()
            .child(self.grip(cx))
            .child(
                div()
                    .flex()
                    .justify_between()
                    .items_center()
                    .pl_3()
                    .child(
                        div()
                            .text_xl()
                            .font_weight(FontWeight::SEMIBOLD)
                            .child("File format"),
                    )
                    .child(self.icon_button(
                        "close-formats",
                        "Close formats",
                        controls::CLOSE,
                        |this, _, cx| this.dismiss_sheet(cx),
                        cx,
                    )),
            );
        for (value, name) in FORMAT_OPTIONS {
            if !page.import && value == Format::OnePasswordPux {
                continue;
            }
            let selected = value == page.format;
            sheet = sheet.child(
                self.button_surface(
                    name,
                    name,
                    gpui::Corners::all(0.75),
                    move |this, window, cx| {
                        if let Page::Transfer(current) = &mut this.page
                            && current.format != value
                        {
                            let mut next = Transfer::new(false);
                            next.format = value;
                            next.import = current.import;
                            **current = next;
                            window.blur(cx);
                            this.clear_inputs();
                        }
                        this.dismiss_sheet(cx);
                    },
                    cx,
                )
                .px_3()
                .gap_3()
                .child(
                    svg()
                        .data(format_icon(value))
                        .flex_none()
                        .size(px(22.))
                        .text_color(self.colors.fg),
                )
                .child(div().flex_1().child(name))
                .min_h(px(56.))
                .bg(if selected {
                    self.colors.panel
                } else {
                    gpui::hsla(0., 0., 0., 0.)
                })
                .aria_toggled(if selected {
                    Toggled::True
                } else {
                    Toggled::False
                })
                .when(selected, |r| {
                    r.child(
                        svg()
                            .data(controls::CHECK)
                            .size(px(20.))
                            .text_color(self.colors.fg),
                    )
                }),
            );
        }
        self.sheet(sheet, cx)
    }

    fn transfer_options(&self, format: Format, import: bool, cx: &mut Context<Self>) -> Div {
        let backup = format == Format::FactorSeal;
        let labels = if backup {
            ["Create", "Restore"]
        } else {
            ["Export", "Import"]
        };
        let mut body = div().flex().flex_col().gap_3().child(self.segments(
            "direction",
            labels,
            usize::from(import),
            move |this, index, window, cx| {
                let mut next = Transfer::new(backup);
                next.import = index == 1;
                next.format = direction_format(format, next.import);
                this.page = Page::Transfer(Box::new(next));
                window.blur(cx);
                this.clear_inputs();
            },
            cx,
        ));
        if backup {
            body = body.child(div().text_sm().text_color(self.colors.muted).child(if import {
                "Choose an encrypted backup to review before restoring."
            } else {
                "Choose a separate passphrase for your backup. Device keys and permissions stay on this device."
            }));
        } else {
            let name = FORMAT_OPTIONS
                .iter()
                .find(|(f, _)| *f == format)
                .map_or("Choose format", |(_, name)| *name);
            let file = div()
                .flex()
                .flex_col()
                .flex_1()
                .gap_1()
                .child(
                    div()
                        .text_sm()
                        .text_color(self.colors.muted)
                        .child("File format"),
                )
                .child(
                    div()
                        .text_lg()
                        .font_weight(FontWeight::SEMIBOLD)
                        .child(name),
                );
            body = body.child(
                self.button(
                    "format",
                    "",
                    |this, window, cx| {
                        window.blur(cx);
                        this.menu = Some(Menu::Format);
                    },
                    cx,
                )
                .aria_label(format!("File format, {name}"))
                .rounded_xl()
                .py_3()
                .gap_3()
                .child(
                    div().rounded_lg().bg(self.colors.bg).p_3().child(
                        svg()
                            .data(format_icon(format))
                            .size(px(22.))
                            .text_color(self.colors.fg),
                    ),
                )
                .child(file)
                .child(
                    svg()
                        .data(controls::DOWN)
                        .size(px(20.))
                        .text_color(self.colors.muted),
                ),
            );
        }
        body
    }

    fn cxf_options(&self, page: &Transfer, cx: &mut Context<Self>) -> Div {
        let muted = || div().text_sm().text_color(self.colors.muted);
        let mut body = div()
            .flex()
            .flex_col()
            .gap_2()
            .child(div().font_weight(FontWeight::SEMIBOLD).child("Encryption"))
            .child(self.segments(
                "protection",
                ["Passphrase", "Key file"],
                usize::from(page.use_key),
                |this, index, window, cx| {
                    if let Page::Transfer(page) = &mut this.page {
                        page.use_key = index == 1;
                        page.pending = None;
                        page.key = None;
                        window.blur(cx);
                        this.clear_inputs();
                    }
                },
                cx,
            ))
            .child(muted().child(match (page.use_key, page.import) {
                (false, false) => "Keep this passphrase to open the file.",
                (false, true) => "Enter the passphrase used to encrypt this file.",
                (true, false) => "Choose the recipient’s public post-quantum age key.",
                (true, true) => "Choose the private age key that unlocks this file.",
            }));
        if page.use_key {
            let choose = if page.import {
                "Choose private key"
            } else {
                "Choose public key"
            };
            body = body.child(self.button(
                "key-file",
                choose,
                |this, _, _| {
                    if let Page::Transfer(page) = &mut this.page {
                        page.key = None;
                        page.pending = Some(Pick::Key);
                        native::pick_file();
                    }
                },
                cx,
            ));
            body = body.child(muted().child(if page.key.is_some() {
                "Key file selected"
            } else {
                "No key selected"
            }));
        }
        body
    }

    fn archive_field(&mut self, confirm: bool, window: &mut Window, cx: &mut Context<Self>) -> Div {
        let (key, label, prompt) = if confirm {
            ("archive-confirm", "Confirm passphrase", "Repeat passphrase")
        } else {
            ("archive-passphrase", "Passphrase", "Enter passphrase")
        };
        let visible = matches!(&self.page, Page::Transfer(page) if page.reveal == Some(key));
        let input = self.input(key, "", prompt, !visible, window, cx);
        div()
            .flex()
            .flex_col()
            .gap_1()
            .child(
                div()
                    .text_sm()
                    .font_weight(FontWeight::SEMIBOLD)
                    .child(label),
            )
            .child(
                self.input_group(key, window, cx)
                    .child(div().flex_1().min_w_0().child(input))
                    .child(self.icon_button(
                        format!("show-{key}"),
                        format!(
                            "{} {}",
                            if visible { "Hide" } else { "Show" },
                            label.to_lowercase()
                        ),
                        if visible {
                            controls::HIDE
                        } else {
                            controls::EYE
                        },
                        move |this, _, _| {
                            if let Page::Transfer(page) = &mut this.page {
                                page.reveal = (!visible).then_some(key);
                            }
                        },
                        cx,
                    )),
            )
    }

    pub(super) fn transfer_screen(&mut self, window: &mut Window, cx: &mut Context<Self>) -> Div {
        let Page::Transfer(page) = &self.page else {
            return div();
        };
        let backup = page.format == Format::FactorSeal;
        let import = page.import;
        let format = page.format;
        let key = page.use_key;
        let plaintext = page.plaintext;
        let section = div()
            .flex()
            .flex_col()
            .gap_3()
            .when(window.viewport_size().width <= px(350.), |body| {
                body.gap_2()
            });
        let mut body = section.child(self.back_header(
            if backup {
                "Vault backup"
            } else {
                "Transfer credentials"
            },
            |this, window, cx| {
                window.blur(cx);
                this.transfer_back(cx);
            },
            cx,
        ));
        if let Some(summary) = page.summary {
            return body.child(self.import_summary(summary, backup, cx));
        }
        if let Some(review) = &page.review {
            body = body.child(div().text_xl().child(if backup {
                "Review restore"
            } else {
                "Review import"
            }));
            if review.items.len() > 10 {
                body =
                    body.child(self.input("import-query", "", "Find an item", false, window, cx));
            }
            return body.child(self.review_screen(cx));
        }

        body = body.child(self.transfer_options(format, import, cx));
        if format == Format::CxfAge {
            body = body.child(self.cxf_options(page, cx));
        }
        if !key && (backup || format == Format::CxfAge) {
            body = body.child(self.archive_field(false, window, cx));
            if !import {
                body = body.child(self.archive_field(true, window, cx));
            }
        } else if !key && !import {
            body = body
                .child(
                    div()
                        .text_color(self.colors.red)
                        .child("Anyone with this file can read your secrets."),
                )
                .child(self.button(
                    "allow-plaintext",
                    if plaintext {
                        "Plaintext allowed. Undo"
                    } else {
                        "Allow plaintext export"
                    },
                    |this, _, cx| {
                        if let Page::Transfer(page) = &mut this.page {
                            page.plaintext = !page.plaintext;
                            cx.notify();
                        }
                    },
                    cx,
                ));
        }
        body
    }

    pub(super) fn transfer_action(&self, page: &Transfer, cx: &mut Context<Self>) -> Option<Div> {
        if page.summary.is_some() || page.review.is_some() {
            return None;
        }
        let import = page.import;
        let action = match (page.format == Format::FactorSeal, import) {
            (true, true) => "Choose backup",
            (true, false) => "Save backup",
            (false, true) => "Choose file to review",
            (false, false) => "Export file",
        };
        Some(
            div().flex_none().px_4().py_3().child(
                self.primary(
                    "start-transfer",
                    action,
                    |this, _, cx| this.transfer_start(cx),
                    cx,
                )
                .rounded_xl()
                .w_full()
                .min_h(px(54.))
                .flex_row_reverse()
                .gap_2()
                .child(
                    svg()
                        .data(if import {
                            controls::FILE
                        } else {
                            controls::SAVE_FILE
                        })
                        .size(px(20.))
                        .text_color(self.colors.bg),
                ),
            ),
        )
    }

    fn review_screen(&self, cx: &mut Context<Self>) -> Div {
        let Page::Transfer(page) = &self.page else {
            return div();
        };
        let Some(review) = &page.review else {
            return div();
        };
        let mut body = div().flex().flex_col().gap_3();
        if review.items.is_empty() {
            return body.child("No items in this file.");
        }
        let query = self.value("import-query", cx).trim().to_lowercase();
        let added = review
            .choices
            .iter()
            .filter(|&&c| c == ImportChoice::Add)
            .count();
        let replaced = review
            .choices
            .iter()
            .filter(|&&c| c == ImportChoice::Replace)
            .count();
        body = body.child(div().text_sm().text_color(self.colors.muted).child(format!(
            "{added} to add, {replaced} to replace across all results"
        )));
        let mut found = false;
        for (group, title) in [
            (Group::New, "New"),
            (Group::Changed, "Changed"),
            (Group::Current, "Up to date"),
        ] {
            let indices = review.matches(group, &query);
            if indices.is_empty() {
                continue;
            }
            found = true;
            let n = indices.len();
            let shown = review.shown[group as usize];
            let mut header = div().flex().items_center().justify_between().gap_2().child(
                div()
                    .font_weight(FontWeight::SEMIBOLD)
                    .child(format!("{title} ({n})")),
            );
            if group != Group::Current {
                let select = indices
                    .iter()
                    .any(|&i| review.choices[i] == ImportChoice::Skip);
                let members = indices.clone();
                header = header.child(self.button(
                    ("group", group as usize),
                    if select { "Select all" } else { "Clear all" },
                    move |this, _, cx| {
                        if let Some(review) = this.review_mut() {
                            review.select(&members, select);
                            cx.notify();
                        }
                    },
                    cx,
                ));
            }
            body = body.child(header);
            for &item in indices.iter().take(shown) {
                body = body.child(self.review_row(review, item, cx));
            }
            if shown < n {
                body = body.child(self.button(
                    ("more", group as usize),
                    format!("Show {} more", PAGE_SIZE.min(n - shown)),
                    move |this, _, cx| {
                        if let Some(review) = this.review_mut() {
                            review.shown[group as usize] += PAGE_SIZE;
                            cx.notify();
                        }
                    },
                    cx,
                ));
            }
        }
        if !found {
            body = body.child("No matching items.");
        }
        if added + replaced > 0 {
            let action = if page.format == Format::FactorSeal {
                "Restore"
            } else {
                "Import"
            };
            body = body.child(self.primary(
                "commit",
                format!("{action} {} selected", added + replaced),
                |this, _, cx| this.import_commit(cx),
                cx,
            ));
        }
        body.child(self.button(
            "cancel-import",
            "Cancel",
            |this, _, cx| this.transfer_back(cx),
            cx,
        ))
    }

    fn review_row(&self, review: &Review, i: usize, cx: &mut Context<Self>) -> Div {
        let item = &review.items[i];
        let group = Group::of(item);
        let selected = review.choices[i] != ImportChoice::Skip;
        let muted = || div().text_sm().text_color(self.colors.muted);
        let mut row = div()
            .flex()
            .flex_col()
            .gap_2()
            .p_3()
            .rounded_lg()
            .bg(self.colors.panel)
            .child(div().truncate().child(item.title.clone()));
        for detail in [item.username.as_ref(), item.website.as_ref()]
            .into_iter()
            .flatten()
        {
            row = row.child(muted().truncate().child(detail.clone()));
        }
        if group == Group::Changed {
            let fields = item
                .changes
                .iter()
                .map(change_label)
                .collect::<Vec<_>>()
                .join(", ");
            row = row.child(muted().child(format!("Changed {fields}")));
        }
        if !item.retained.is_empty() {
            let retained = item
                .retained
                .iter()
                .copied()
                .map(retained_label)
                .collect::<Vec<_>>()
                .join(", ");
            row =
                row.child(muted().child(format!("Stored for export only, including {retained}.")));
        }
        if group == Group::Current {
            return row;
        }
        let toggle = move |this: &mut Self, _: &mut Window, cx: &mut Context<Self>| {
            if let Some(review) = this.review_mut() {
                review.select(&[i], !selected);
                cx.notify();
            }
        };
        let select = if group == Group::Changed {
            "Replace"
        } else {
            "Add"
        };
        let mut actions = div().flex().gap_2().flex_wrap().child(if selected {
            self.primary(("choose", i), format!("{select} ✓"), toggle, cx)
                .min_w(px(112.))
        } else {
            self.button(("choose", i), select, toggle, cx)
                .bg(self.colors.bg)
                .min_w(px(112.))
        });
        let details = review.details.as_ref().filter(|d| d.item == i);
        if group == Group::Changed && item.changes.iter().any(|c| *c != ImportChange::Source) {
            actions = actions.child(self.button(
                ("compare", i),
                if details.is_some() {
                    "Close"
                } else {
                    "Compare"
                },
                move |this, _, cx| this.compare(i, None, cx),
                cx,
            ));
        }
        row = row.child(actions);
        if let Some(details) = details {
            row = row.child(self.comparison_panel(details, cx));
        }
        row
    }

    fn comparison_panel(&self, details: &Details, cx: &mut Context<Self>) -> Div {
        let i = details.item;
        let muted = || div().text_sm().text_color(self.colors.muted);
        let mut row = div().flex().flex_col().gap_2();
        for (index, pair) in details.comparisons.iter().enumerate() {
            if let Some(section) = &pair.section {
                row = row.child(muted().child(section.clone()));
            }
            row = row
                .child(change_label(&pair.change).to_owned())
                .child(muted().child("Saved"))
                .child(comparison_text(&pair.current))
                .child(muted().child("Incoming"))
                .child(comparison_text(&pair.incoming));
            if [&pair.current, &pair.incoming]
                .iter()
                .any(|v| v.concealed && v.filled)
            {
                let label = if details.revealed == Some(index) {
                    "Hide"
                } else {
                    "Reveal"
                };
                row = row.child(self.button(
                    ("show-change", index),
                    label,
                    move |this, _, cx| this.compare(i, Some(index), cx),
                    cx,
                ));
            }
        }
        row
    }
}

#[cfg(test)]
mod tests {
    use super::{
        FORMAT_OPTIONS, Format, Group, ImportChange, ImportChoice, ImportItem, Kind, Review,
        Secret, Transfer, TransferKey, Zeroizing, controls, direction_format, format_icon,
    };

    #[test]
    fn switching_direction_keeps_the_provider_and_never_exports_pux() {
        for (f, _) in FORMAT_OPTIONS {
            assert_eq!(direction_format(f, true), f);
            assert_eq!(
                direction_format(f, false),
                if f == Format::OnePasswordPux {
                    Format::OnePasswordCsv
                } else {
                    f
                }
            );
            assert_ne!(format_icon(f), controls::FILE);
        }
    }

    fn record(title: &str, existing: bool, changes: Vec<ImportChange>) -> ImportItem {
        ImportItem {
            title: title.into(),
            username: None,
            website: None,
            existing,
            changes,
            kind: Kind::Login,
            retained: Vec::new(),
        }
    }

    #[test]
    fn replacement_requires_selection_and_filtering_keeps_original_indices() {
        let mut review = Review::new(
            1,
            vec![
                record("Zulu", true, vec![ImportChange::Title]),
                record("Charlie", false, vec![]),
                record("Alpha", true, vec![ImportChange::Notes]),
                record("Beta", true, vec![]),
            ],
        );
        assert_eq!(
            review.choices,
            [
                ImportChoice::Skip,
                ImportChoice::Add,
                ImportChoice::Skip,
                ImportChoice::Skip
            ]
        );
        assert_eq!(review.matches(Group::Changed, ""), [2, 0]);
        let results = review.matches(Group::Changed, "al");
        review.select(&results, true);
        review.select(&[3], true);
        assert_eq!(
            review.choices,
            [
                ImportChoice::Skip,
                ImportChoice::Add,
                ImportChoice::Replace,
                ImportChoice::Skip
            ]
        );
    }

    #[test]
    fn exports_need_matching_passphrases_or_explicit_plaintext_consent() {
        let mut page = Transfer::new(true);
        let pass = || Zeroizing::new("first".to_owned());
        assert!(page.key(pass(), "second").is_err());
        assert!(matches!(
            page.key(pass(), "first"),
            Ok(Some(TransferKey::Passphrase(_)))
        ));
        page.format = Format::KeePassCsv;
        assert!(page.key(pass(), "").is_err());
        page.plaintext = true;
        assert!(matches!(page.key(pass(), ""), Ok(None)));
        page.format = Format::OnePasswordPux;
        assert!(page.key(pass(), "").is_err());
        page.import = true;
        page.plaintext = false;
        assert!(matches!(page.key(pass(), ""), Ok(None)));
    }

    #[test]
    fn encrypted_transfers_never_fall_back_when_a_key_file_is_missing() {
        let mut page = Transfer::new(false);
        page.use_key = true;
        let pass = || Zeroizing::new("passphrase".to_owned());
        assert!(page.key(pass(), "passphrase").is_err());
        page.key = Some(Secret(pass()));
        assert!(matches!(
            page.key(pass(), ""),
            Ok(Some(TransferKey::KeyFile(_)))
        ));
        assert!(page.key.is_none());
    }
}
