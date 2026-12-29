//! Transfers reuse the core's import review. Filtering and sorting only change
//! displayed indices so each choice always refers to its original record.
use super::*;
use data_encoding::BASE64;
use factorseal::transfer::{
    MAX_TRANSFER_FILE_BYTES, UnusableData,
    cxf::{self, HybridIdentity, HybridRecipient},
    import_plan::{ImportChange, ImportChoice, ImportSummary},
};

const FORMAT_OPTIONS: [(Format, &str); 5] = [
    (Format::CxfAge, "Encrypted CXF"),
    (Format::BitwardenJson, "Bitwarden JSON"),
    (Format::OnePasswordCsv, "1Password CSV"),
    (Format::KeePassCsv, "KeePass CSV"),
    (Format::OnePasswordPux, "1Password 1PUX"),
];
const PAGE_SIZE: usize = 50;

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

// A file picker can return any document. Check the role of the key before
// enabling the next step, and never derive a display label from private data.
struct SelectedKey {
    key: Secret,
    label: String,
}

impl SelectedKey {
    fn parse(data: &[u8], import: bool) -> Result<Self, &'static str> {
        if data.is_empty() || data.len() > 64 * 1024 {
            return Err("Choose a nonempty key file up to 64 KiB.");
        }
        let text = std::str::from_utf8(data).map_err(|_| "Choose an age key in a text file.")?;
        let label = if import {
            cxf::parse_key_file::<HybridIdentity>(data)
                .map_err(|_| "Choose one private post-quantum age key.")?;
            "Private key selected".to_owned()
        } else {
            cxf::parse_key_file::<HybridRecipient>(data)
                .map_err(|_| "Choose one public post-quantum age key.")?;
            let public = text
                .lines()
                .map(str::trim)
                .find(|line| !line.is_empty() && !line.starts_with('#'))
                .ok_or("No public key found.")?;
            // The validated public recipient is ASCII. Exclude file comments
            // and show both ends so a mistaken selection is visible.
            format!(
                "Public key: {}…{}",
                &public[..14],
                &public[public.len() - 10..]
            )
        };
        Ok(Self {
            key: Secret(Zeroizing::new(text.to_owned())),
            label,
        })
    }
}

enum Pick {
    Key,
    Import(Option<TransferKey>),
}

// Where Back leads.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Origin {
    Settings,
    Vault,
}

pub(super) struct Transfer {
    pub(super) reveal: Option<(&'static str, Instant)>,
    pub(super) validation: Option<&'static str>,
    format: Format,
    import: bool,
    origin: Origin,
    use_key: bool,
    key: Option<SelectedKey>,
    plaintext: bool,
    pending: Option<Pick>,
    review: Option<Review>,
    summary: Option<ImportSummary>,
    // What a long request is doing, shown while the app is busy with it.
    working: Option<&'static str>,
}

impl Transfer {
    pub(super) fn is_backup(&self) -> bool {
        self.format == Format::FactorSeal
    }

    pub(super) fn title(&self) -> &'static str {
        match (self.is_backup(), self.review.is_some()) {
            (true, true) => "Review restore",
            (false, true) => "Review import",
            (true, false) => "Vault backup",
            (false, false) => "Transfer credentials",
        }
    }

    pub(super) fn hide_expired(&mut self) -> bool {
        let hidden = self
            .reveal
            .take_if(|(_, at)| at.elapsed() >= REVEAL_TIME)
            .is_some();
        if let Some(details) = self.review.as_mut().and_then(|r| r.details.as_mut())
            && let Some((row, _)) = details
                .revealed
                .take_if(|(_, at)| at.elapsed() >= REVEAL_TIME)
            && let Some(pair) = details.comparisons.get_mut(row)
        {
            // Keep the comparison in place but drop the revealed strings.
            for value in [&mut pair.current, &mut pair.incoming] {
                if value.concealed {
                    value.value = None;
                }
            }
            return true;
        }
        hidden
    }

    // A review asks before it is left, so it has no page to preview behind it.
    pub(super) fn returns_to(&self) -> Option<Origin> {
        self.review.is_none().then_some(self.origin)
    }

    // Start over with another choice, but keep the way back.
    fn restart(&mut self, next: Self) {
        *self = Self {
            origin: self.origin,
            ..next
        };
    }

    pub(super) fn new(backup: bool) -> Self {
        Self {
            reveal: None,
            validation: None,
            format: if backup {
                Format::FactorSeal
            } else {
                Format::CxfAge
            },
            import: false,
            origin: Origin::Settings,
            use_key: false,
            key: None,
            plaintext: false,
            pending: None,
            review: None,
            summary: None,
            working: None,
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
                .map(|selected| Some(TransferKey::KeyFile(selected.key)))
                .ok_or("Choose a key file first."),
            Format::CxfAge | Format::FactorSeal => {
                if passphrase.is_empty() {
                    return Err("Enter a passphrase.");
                }
                if !self.import && passphrase.as_str() != confirm {
                    return Err("Passphrases don’t match. Confirm again.");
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
    revealed: Option<(usize, Instant)>,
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
    fn initial_choice(item: &ImportItem) -> ImportChoice {
        if item.existing {
            ImportChoice::Skip
        } else {
            ImportChoice::Add
        }
    }

    fn counts(&self) -> (usize, usize) {
        (
            self.choices
                .iter()
                .filter(|&&c| c == ImportChoice::Add)
                .count(),
            self.choices
                .iter()
                .filter(|&&c| c == ImportChoice::Replace)
                .count(),
        )
    }

    fn new(id: u64, items: Vec<ImportItem>) -> Self {
        let mut order: Vec<_> = (0..items.len()).collect();
        order.sort_by_cached_key(|&i| items[i].title.to_lowercase());
        let choices = items.iter().map(Self::initial_choice).collect();
        Self {
            id,
            items,
            order,
            choices,
            details: None,
            shown: [PAGE_SIZE, PAGE_SIZE, 0],
        }
    }

    fn changed(&self) -> bool {
        self.items
            .iter()
            .zip(&self.choices)
            .any(|(item, choice)| *choice != Self::initial_choice(item))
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

pub(super) fn retained_label(value: UnusableData) -> &'static str {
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
        if let Some(review) = &mut page.review {
            if review.details.take().is_some() {
                cx.notify();
            } else if review.changed() {
                self.menu = Some(Menu::DiscardReview);
                cx.notify();
            } else {
                self.cancel_review(cx);
            }
        } else if page.origin == Origin::Vault {
            self.home(cx);
        } else {
            self.clear_page_inputs();
            self.page = Page::More;
            cx.notify();
        }
    }

    pub(super) fn import_from_app(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        window.blur(cx);
        self.menu = None;
        self.clear_page_inputs();
        let mut page = Transfer::new(false);
        page.import = true;
        page.origin = Origin::Vault;
        self.page = Page::Transfer(Box::new(page));
        cx.notify();
    }

    pub(super) fn cancel_review(&mut self, cx: &mut Context<Self>) {
        let Page::Transfer(page) = &mut self.page else {
            return;
        };
        self.menu = None;
        if let Some(review) = page.review.take() {
            page.working = None;
            self.clear_page_inputs();
            self.scroll = ScrollHandle::new();
            self.request(
                Request::ImportCancel { review: review.id },
                cx,
                |_, _, _, cx| cx.notify(),
            );
        }
    }

    fn transfer_start(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let passphrase = Zeroizing::new(self.value("archive-passphrase", cx));
        let confirm = Zeroizing::new(self.value("archive-confirm", cx));
        let Page::Transfer(page) = &mut self.page else {
            return;
        };
        let field = if passphrase.is_empty() {
            "archive-passphrase"
        } else {
            "archive-confirm"
        };
        page.reveal = None;
        let key = match page.key(passphrase, &confirm) {
            Ok(key) => key,
            Err(error) => {
                page.validation = Some(error);
                self.correct_input(field, window, cx);
                cx.notify();
                return;
            }
        };
        window.blur(cx);
        if page.import {
            page.pending = Some(Pick::Import(key));
            self.clear_page_inputs();
            native::pick_file();
        } else {
            let format = page.format;
            page.working = Some(if page.is_backup() {
                "Saving backup…"
            } else {
                "Exporting…"
            });
            page.plaintext = false;
            page.validation = None;
            self.request(
                Request::Export { format, key },
                cx,
                |this, response, _, _| {
                    this.clear_page_inputs();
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

    pub(super) fn transfer_file(
        &mut self,
        data: Option<Zeroizing<Vec<u8>>>,
        cx: &mut Context<Self>,
    ) {
        let Page::Transfer(page) = &mut self.page else {
            return;
        };
        // Drop the pending key on cancellation too, without treating Back as an error.
        let (Some(pending), Some(data)) = (page.pending.take(), data) else {
            return;
        };
        match pending {
            Pick::Key => {
                match SelectedKey::parse(&data, page.import) {
                    Ok(key) => page.key = Some(key),
                    Err(message) => page.validation = Some(message),
                }
                cx.notify();
            }
            Pick::Import(key) => {
                if data.is_empty() || data.len() as u64 > MAX_TRANSFER_FILE_BYTES {
                    self.message("Choose a readable, nonempty file up to 256 MB.");
                    return;
                }
                let file = Secret(Zeroizing::new(BASE64.encode(&data)));
                drop(data);
                let format = page.format;
                page.working = Some("Reading file…");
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

    pub(super) fn confirm_replacements(
        &self,
        page: &Transfer,
        cx: &mut Context<Self>,
    ) -> Stateful<Div> {
        let (added, replaced) = page.review.as_ref().map_or((0, 0), Review::counts);
        let noun = if replaced == 1 { "item" } else { "items" };
        let question = if added == 0 {
            format!("Replace {replaced} saved {noun}?")
        } else {
            let new = if added == 1 { "item" } else { "items" };
            format!("Add {added} {new} and replace {replaced} saved {noun}?")
        };
        self.discard_sheet(
            question,
            if page.format == Format::FactorSeal {
                "Restore and replace"
            } else {
                "Import and replace"
            },
            "Keep reviewing",
            Self::import_commit,
            cx,
        )
    }

    fn import_commit(&mut self, cx: &mut Context<Self>) {
        let Page::Transfer(page) = &mut self.page else {
            return;
        };
        let Some(review) = page.review.as_mut() else {
            return;
        };
        let (added, replaced) = review.counts();
        if added + replaced == 0 {
            return;
        }
        if replaced > 0 && self.menu != Some(Menu::ReplaceImport) {
            review.details = None;
            self.menu = Some(Menu::ReplaceImport);
            cx.notify();
            return;
        }
        self.menu = None;
        // The core consumes the review even if the vault changed while reviewing.
        let Some(review) = page.review.take() else {
            return;
        };
        page.working = Some(if page.is_backup() {
            "Restoring…"
        } else {
            "Importing…"
        });
        self.clear_page_inputs();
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
        ]
        .into_iter()
        .filter(|(label, count)| *count > 0 || *label == "Added")
        {
            counts = counts.child(
                div()
                    .flex()
                    .items_center()
                    .justify_between()
                    .gap_2()
                    .py_2()
                    .child(div().flex_1().say(label))
                    .child(
                        div()
                            .font_weight(FontWeight::SEMIBOLD)
                            .say(count.to_string()),
                    ),
            );
        }
        let body = div()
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
                    .child(
                        div()
                            .text_xl()
                            .font_weight(FontWeight::SEMIBOLD)
                            .say(if backup {
                                "Restore complete"
                            } else {
                                "Import complete"
                            }),
                    ),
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
        let revealed = reveal.filter(|row| {
            !previous.is_some_and(|d| d.item == item && d.revealed.is_some_and(|(i, _)| i == *row))
        });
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
                    revealed: revealed.map(|row| (row, Instant::now())),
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
            .restrict_scroll_to_axis()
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
                            .say("File format"),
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
                            current.restart(next);
                            window.blur(cx);
                            this.clear_page_inputs();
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
                if let Page::Transfer(current) = &mut this.page {
                    current.restart(next);
                }
                window.blur(cx);
                this.clear_page_inputs();
            },
            cx,
        ));
        if backup {
            body = body.child(div().text_sm().text_color(self.colors.muted).say(if import {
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
                        if let Page::Transfer(page) = &mut this.page {
                            page.reveal = None;
                        }
                        this.menu = Some(Menu::Format);
                    },
                    cx,
                )
                .aria_label(format!("File format, {name}"))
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
            .child(div().font_weight(FontWeight::SEMIBOLD).say("Encryption"))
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
                        this.clear_page_inputs();
                    }
                },
                cx,
            ))
            .child(muted().say(match (page.use_key, page.import) {
                (false, false) => "Keep this passphrase to open the file.",
                (false, true) => "Enter the passphrase used to encrypt this file.",
                (true, false) => "Choose the recipient’s public post-quantum age key.",
                (true, true) => "Choose the private age key that unlocks this file.",
            }));
        if page.use_key {
            let choose = match (page.import, page.key.is_some()) {
                (true, false) => "Choose private key",
                (false, false) => "Choose public key",
                (true, true) => "Change private key",
                (false, true) => "Change public key",
            };
            body = body.child(self.button(
                "key-file",
                choose,
                |this, _, _| {
                    if let Page::Transfer(page) = &mut this.page {
                        page.key = None;
                        page.validation = None;
                        page.pending = Some(Pick::Key);
                        native::pick_file();
                    }
                },
                cx,
            ));
            if let Some(selected) = &page.key {
                body = body.child(muted().say(breakable(&selected.label)));
            }
        }
        body
    }

    fn archive_field(&mut self, confirm: bool, window: &mut Window, cx: &mut Context<Self>) -> Div {
        let (key, label, prompt) = if confirm {
            ("archive-confirm", "Confirm passphrase", "Repeat passphrase")
        } else {
            ("archive-passphrase", "Passphrase", "Enter passphrase")
        };
        let visible = matches!(&self.page, Page::Transfer(page) if page.reveal.is_some_and(|(field, _)| field == key));
        let input = self.input(key, "", prompt, !visible, window, cx);
        div()
            .flex()
            .flex_col()
            .gap_1()
            .child(div().text_sm().font_weight(FontWeight::SEMIBOLD).say(label))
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
                                page.reveal = (!visible).then(|| (key, Instant::now()));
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
        let mut body = div()
            .flex()
            .flex_col()
            .gap_3()
            .when(window.viewport_size().width <= px(350.), |body| {
                body.gap_2()
            });
        if let Some(summary) = page.summary {
            return body.child(self.import_summary(summary, backup, cx));
        }
        if let Some(review) = &page.review {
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
                        .say("Anyone with this file can read your secrets."),
                )
                .child(self.check_option(
                    "allow-plaintext",
                    "Allow unencrypted export",
                    plaintext,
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
        if page.summary.is_some() {
            return None;
        }
        if let Some(working) = page.working.filter(|_| self.busy && page.review.is_none()) {
            let progress = self.primary_when(false, "transfer-working", working, |_, _, _| {}, cx);
            return Some(
                div()
                    .flex_none()
                    .px_4()
                    .py_3()
                    .child(progress.rounded_xl().w_full().min_h(px(54.))),
            );
        }
        if let Some(review) = &page.review {
            let (added, replaced) = review.counts();
            let count = added + replaced;
            if count == 0 {
                return None;
            }
            let action = if page.format == Format::FactorSeal {
                "Restore"
            } else {
                "Import"
            };
            return Some(
                div().flex_none().px_4().py_3().child(
                    self.primary(
                        "commit",
                        format!("{action} {count} selected"),
                        |this, window, cx| {
                            window.blur(cx);
                            this.import_commit(cx);
                        },
                        cx,
                    )
                    .rounded_xl()
                    .min_h(px(54.))
                    .w_full(),
                ),
            );
        }
        let import = page.import;
        let enabled = match page.format {
            Format::CxfAge if page.use_key => page.key.is_some(),
            Format::CxfAge | Format::FactorSeal => true,
            _ => import || page.plaintext,
        };
        let action = match (page.format == Format::FactorSeal, import) {
            (true, true) => "Choose backup",
            (true, false) => "Save backup",
            (false, true) => "Choose file to review",
            (false, false) if page.format != Format::CxfAge => "Export unencrypted file",
            (false, false) => "Export file",
        };
        Some(
            div()
                .flex_none()
                .px_4()
                .py_3()
                .when_some(page.validation, |footer, message| {
                    footer.child(
                        div()
                            .text_sm()
                            .text_color(self.colors.red)
                            .pb_2()
                            .say(message),
                    )
                })
                .child(
                    self.primary_when(enabled, "start-transfer", action, Self::transfer_start, cx)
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
                                .text_color(if enabled {
                                    self.colors.bg
                                } else {
                                    self.colors.muted
                                }),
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
            return body.say("No items in this file.");
        }
        let query = self.value("import-query", cx).trim().to_lowercase();
        let (added, replaced) = review.counts();
        body = body.child(self.caption(selection_label(added, replaced, !query.is_empty())));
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
                    .say(format!("{title} ({n})")),
            );
            if group != Group::Current {
                let select = indices
                    .iter()
                    .any(|&i| review.choices[i] == ImportChoice::Skip);
                let members = indices.clone();
                header = header.child(self.button(
                    ("group", group as usize),
                    if select {
                        format!("Select {n}")
                    } else {
                        format!("Clear {n}")
                    },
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
            let rows = indices.iter().take(shown);
            body = body.child(
                div().flex().flex_col().children(
                    rows.map(|&item| self.review_row(review, item, cx))
                        .collect::<Vec<_>>(),
                ),
            );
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
            body = body.say("No matching items.");
        }
        body
    }

    fn review_row(&self, review: &Review, i: usize, cx: &mut Context<Self>) -> Div {
        let item = &review.items[i];
        let group = Group::of(item);
        let selected = review.choices[i] != ImportChoice::Skip;
        let names = |labels: Vec<&str>| labels.join(", ");
        let changed = (group == Group::Changed).then(|| {
            format!(
                "Changed {}",
                names(item.changes.iter().map(change_label).collect())
            )
        });
        let retained = (!item.retained.is_empty()).then(|| {
            let kept = item.retained.iter().copied().map(retained_label);
            format!(
                "Stored for export only, including {}.",
                names(kept.collect())
            )
        });
        let details: Vec<_> = [&item.username, &item.website, &changed, &retained]
            .into_iter()
            .flatten()
            .collect();
        let row = div()
            .flex()
            .flex_col()
            .gap_2()
            .py_2()
            .border_t_1()
            .border_color(self.colors.line);
        if group == Group::Current {
            return row
                .child(
                    div()
                        .font_weight(FontWeight::SEMIBOLD)
                        .say(breakable(&item.title)),
                )
                .children(details.into_iter().map(|detail| {
                    div()
                        .text_sm()
                        .text_color(self.colors.muted)
                        .say(breakable(detail))
                }));
        }
        let action = if group == Group::Changed {
            "Replace"
        } else {
            "Add"
        };
        let label = details
            .iter()
            .fold(format!("{action} {}", item.title), |label, detail| {
                format!("{label}, {detail}")
            });
        let content = div()
            .flex()
            .flex_col()
            .child(
                div()
                    .font_weight(FontWeight::SEMIBOLD)
                    .child(breakable(&item.title)),
            )
            .children(details.into_iter().map(|detail| {
                div()
                    .text_sm()
                    .text_color(self.colors.muted)
                    .child(breakable(detail))
            }));
        let open = review.details.as_ref().filter(|d| d.item == i);
        let comparable =
            group == Group::Changed && item.changes.iter().any(|c| *c != ImportChange::Source);
        row.child(self.check_row(
            ("choose", i),
            label,
            selected,
            content,
            move |this, _, cx| {
                if let Some(review) = this.review_mut() {
                    review.select(&[i], !selected);
                    cx.notify();
                }
            },
            cx,
        ))
        .when(comparable, |row| {
            let label = if open.is_some() { "Close" } else { "Compare" };
            row.child(
                self.button(
                    ("compare", i),
                    label,
                    move |this, _, cx| this.compare(i, None, cx),
                    cx,
                )
                .aria_label(format!("{label} {}", item.title)),
            )
        })
        .children(open.map(|details| self.comparison_panel(details, cx)))
    }

    fn comparison_panel(&self, details: &Details, cx: &mut Context<Self>) -> Div {
        let i = details.item;
        let muted = || div().text_sm().text_color(self.colors.muted);
        let mut row = div().flex().flex_col().gap_2();
        for (index, pair) in details.comparisons.iter().enumerate() {
            if let Some(section) = &pair.section {
                row = row.child(muted().say(breakable(section)));
            }
            row = row
                .say(breakable(change_label(&pair.change)))
                .child(muted().say("Saved"))
                .say(breakable(&comparison_text(&pair.current)))
                .child(muted().say("Incoming"))
                .say(breakable(&comparison_text(&pair.incoming)));
            if [&pair.current, &pair.incoming]
                .iter()
                .any(|v| v.concealed && v.filled)
            {
                let label = if details.revealed.is_some_and(|(i, _)| i == index) {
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

// Rows hidden by the search still count.
fn selection_label(added: usize, replaced: usize, searching: bool) -> String {
    let label = match (added, replaced) {
        (0, 0) => return "Nothing selected".into(),
        (added, 0) => format!("{added} to add"),
        (0, replaced) => format!("{replaced} to replace"),
        (added, replaced) => format!("{added} to add, {replaced} to replace"),
    };
    if searching {
        format!("{label} across all results")
    } else {
        label
    }
}

#[cfg(test)]
mod tests {
    use super::{
        Details, FORMAT_OPTIONS, Format, Group, ImportChange, ImportChoice, ImportComparison,
        ImportItem, ImportValue, Instant, Kind, REVEAL_TIME, Review, SelectedKey, Transfer,
        TransferKey, Zeroizing, controls, direction_format, format_icon, selection_label,
    };

    #[test]
    fn the_import_summary_names_only_what_will_happen() {
        for (added, replaced, searching, label) in [
            (0, 0, true, "Nothing selected"),
            (7, 0, false, "7 to add"),
            (0, 1, false, "1 to replace"),
            (7, 1, true, "7 to add, 1 to replace across all results"),
        ] {
            assert_eq!(selection_label(added, replaced, searching), label);
        }
    }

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
    fn expiring_sensitive_comparisons_keeps_the_review_and_nonsecret_values() {
        use crate::api::Revealed;
        let mut page = Transfer::new(false);
        let mut review = Review::new(7, vec![record("Mail", true, vec![ImportChange::Notes])]);
        let value = |concealed| ImportValue {
            concealed,
            filled: true,
            context: None,
            value: Some(Revealed(Zeroizing::new("demo".to_owned()))),
        };
        review.details = Some(Details {
            item: 0,
            revealed: Some((0, Instant::now().checked_sub(REVEAL_TIME).unwrap())),
            comparisons: vec![ImportComparison {
                change: ImportChange::Notes,
                section: None,
                current: value(true),
                incoming: value(false),
            }],
        });
        page.review = Some(review);
        assert!(page.hide_expired());
        let details = page.review.as_ref().unwrap().details.as_ref().unwrap();
        assert!(details.revealed.is_none());
        assert!(details.comparisons[0].current.value.is_none());
        assert!(details.comparisons[0].incoming.value.is_some());
        assert!(!page.hide_expired());
        let mut backup = Transfer::new(true);
        backup.reveal = Some(("archive-passphrase", Instant::now()));
        assert!(!backup.hide_expired());
        backup.reveal = Some((
            "archive-passphrase",
            Instant::now().checked_sub(REVEAL_TIME).unwrap(),
        ));
        assert!(backup.hide_expired());
        assert!(backup.reveal.is_none());
    }

    #[test]
    fn changing_the_format_keeps_the_way_back() {
        use super::Origin;
        let mut page = Transfer::new(false);
        assert_eq!(page.returns_to(), Some(Origin::Settings));
        page.origin = Origin::Vault;
        page.restart(Transfer::new(false));
        assert_eq!(page.returns_to(), Some(Origin::Vault));
        page.review = Some(Review::new(1, vec![]));
        assert_eq!(page.returns_to(), None);
    }

    #[test]
    fn only_modified_import_choices_need_discard_confirmation() {
        let mut review = Review::new(
            1,
            vec![
                record("New", false, vec![]),
                record("Changed", true, vec![ImportChange::Notes]),
            ],
        );
        assert!(!review.changed());
        review.select(&[0], false);
        assert!(review.changed());
        assert_eq!(review.counts(), (0, 0));
        review.select(&[0, 1], true);
        assert!(review.changed());
        assert_eq!(review.counts(), (1, 1));
        review.select(&[1], false);
        assert!(!review.changed());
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

    const PUBLIC_KEY: &[u8] =
        include_bytes!("../../../../tests/fixtures/transfer/cxf/hybrid-recipient.txt");

    #[test]
    fn an_export_recipient_is_not_an_import_identity() {
        let mut commented = b"# ignored-comment\n".to_vec();
        commented.extend_from_slice(PUBLIC_KEY);
        let selected = SelectedKey::parse(&commented, false).unwrap();
        assert!(selected.label.starts_with("Public key: age1"));
        assert!(!selected.label.contains("ignored-comment"));
        assert!(SelectedKey::parse(&commented, true).is_err());
        assert!(SelectedKey::parse(b"not a key", false).is_err());
        assert!(SelectedKey::parse(&vec![b'x'; 65_537], true).is_err());
        commented.push(b'\n');
        commented.extend_from_slice(PUBLIC_KEY);
        assert!(SelectedKey::parse(&commented, false).is_err());
    }

    #[test]
    fn encrypted_transfers_never_fall_back_when_a_key_file_is_missing() {
        let mut page = Transfer::new(false);
        page.use_key = true;
        let pass = || Zeroizing::new("passphrase".to_owned());
        assert!(page.key(pass(), "passphrase").is_err());
        page.key = Some(SelectedKey::parse(PUBLIC_KEY, false).unwrap());
        assert!(matches!(
            page.key(pass(), ""),
            Ok(Some(TransferKey::KeyFile(_)))
        ));
        assert!(page.key.is_none());
    }
}
