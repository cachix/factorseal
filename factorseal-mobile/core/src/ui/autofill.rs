//! One Android autofill request. The destination comes from the system form,
//! never from a selected login or the app-supplied display name.
use super::*;
use crate::api::{FillConsent, Login, SaveTarget, Site};
use crate::autofill::Target;
use serde::Deserialize;

const BATCH: usize = 40;
const SEARCH: &str = "autofill-search";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Form {
    site: Site,
    label: String,
    username: Option<Secret>,
    password: Option<Secret>,
}

enum Flow {
    Choose,
    Confirm { id: String, remember: bool },
    Save { username: Secret, password: Secret },
    Done,
}

enum SaveChoice<'a> {
    New,
    Update(&'a Login),
    Ambiguous,
}

struct Accounts {
    linked: Vec<Login>,
    others: Vec<Login>,
}

pub(super) struct Autofill {
    site: Site,
    title: String,
    flow: Flow,
    accounts: Option<Accounts>,
    picker_scroll: Option<ScrollHandle>,
    limit: usize,
}

impl Autofill {
    pub(super) fn parse(json: &str) -> Option<Self> {
        let Form {
            site,
            label,
            username,
            password,
        } = serde_json::from_str(json).ok()?;
        let flow = match (username, password) {
            (None, None) => Flow::Choose,
            (Some(username), Some(password)) if !password.0.is_empty() => {
                Flow::Save { username, password }
            }
            _ => return None,
        };
        // Use the same validated origin as the vault, including any nondefault port.
        let (site, title) = match Target::of(&site).ok()? {
            Target::Origin(origin) => (Site::Web(origin.clone()), origin),
            Target::App(_) => {
                let Site::App(package) = &site else {
                    return None;
                };
                let name = label
                    .trim()
                    .strip_suffix(&format!(" ({package})"))
                    .unwrap_or(&label)
                    .trim();
                let safe = !name.is_empty()
                    && name.chars().count() <= 60
                    && activity::visible_text(name) == name
                    && !name.chars().any(|c| {
                        c.is_control()
                            || matches!(c, '\u{2028}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
                    });
                let title = if safe {
                    name.to_owned()
                } else {
                    package.clone()
                };
                (site, title)
            }
        };
        Some(Self {
            site,
            title,
            flow,
            accounts: None,
            picker_scroll: None,
            limit: BATCH,
        })
    }

    pub(super) fn destination(&self) -> String {
        match &self.site {
            Site::App(package) if *package != self.title => format!("{} ({package})", self.title),
            Site::App(package) | Site::Web(package) => package.clone(),
        }
    }

    fn select(&mut self, id: &str, consent: FillConsent) -> Option<Request> {
        let accounts = self.accounts.as_ref()?;
        match (&self.flow, consent) {
            (Flow::Choose, FillConsent::Linked)
                if accounts.linked.iter().any(|login| login.id == id) => {}
            (Flow::Choose, FillConsent::Linked) => {
                if accounts.others.iter().any(|login| login.id == id) {
                    self.flow = Flow::Confirm {
                        id: id.to_owned(),
                        remember: false,
                    };
                }
                return None;
            }
            (
                Flow::Confirm {
                    id: chosen,
                    remember,
                },
                FillConsent::Once | FillConsent::Remember,
            ) if chosen == id && *remember == (consent == FillConsent::Remember) => {}
            _ => return None,
        }
        let login = accounts
            .linked
            .iter()
            .chain(&accounts.others)
            .find(|l| l.id == id)?;
        Some(Request::Fill {
            version: Some(login.version),
            id: id.to_owned(),
            site: self.site.clone(),
            consent,
        })
    }

    fn save_choice(&self, username: &str) -> Option<SaveChoice<'_>> {
        let linked = &self.accounts.as_ref()?.linked;
        let mut matches = linked.iter().filter(|item| item.username == username);
        Some(match (matches.next(), matches.next()) {
            // A form that only changes a password rarely says whose it is.
            (None, _) if username.is_empty() && linked.len() == 1 => SaveChoice::Update(&linked[0]),
            (None, _) => SaveChoice::New,
            (Some(login), None) => SaveChoice::Update(login),
            _ => SaveChoice::Ambiguous,
        })
    }

    fn save_request(&self, separate: bool) -> Option<Request> {
        let Flow::Save { username, password } = &self.flow else {
            return None;
        };
        let expected = match self.save_choice(&username.0)? {
            SaveChoice::New => SaveTarget::New,
            SaveChoice::Update(login) if separate && login.username != *username.0 => {
                SaveTarget::New
            }
            SaveChoice::Update(login) => SaveTarget::Update(login.version),
            SaveChoice::Ambiguous => return None,
        };
        Some(Request::SaveLogin {
            expected: Some(expected),
            site: self.site.clone(),
            title: self.title.clone(),
            username: Secret(username.0.clone()),
            password: Secret(password.0.clone()),
        })
    }

    pub(super) fn clear(&mut self) {
        self.flow = Flow::Done;
        self.accounts = None;
        self.picker_scroll = None;
    }
}

fn matches(login: &Login, query: &str) -> bool {
    if query.is_empty() {
        return true;
    }
    let fields = [
        login.title.to_lowercase(),
        login.username.to_lowercase(),
        login
            .related_origin
            .as_deref()
            .unwrap_or_default()
            .to_lowercase(),
    ];
    query
        .split_whitespace()
        .all(|term| fields.iter().any(|field| field.contains(term)))
}

#[cfg(target_os = "android")]
pub(super) const CHROME: &str =
    "In Chrome, also choose Autofill using another service under Settings, Autofill services.";

#[cfg(target_os = "android")]
impl Mobile {
    pub(super) fn autofill_offer(&self, cx: &mut Context<Self>) -> Option<Div> {
        if !self.preferences.offer_autofill || !native::autofill_offered() {
            return None;
        }
        let dismiss = self.button(
            "dismiss-autofill",
            "Not now",
            |this, _, cx| {
                this.preferences.offer_autofill = false;
                this.save_settings();
                cx.notify();
            },
            cx,
        );
        let enable = self.primary(
            "offer-autofill",
            "Set up",
            |_, _, _| native::enable_autofill(),
            cx,
        );
        Some(
            div()
                .flex()
                .flex_col()
                .gap_2()
                .p_4()
                .rounded_xl()
                .bg(self.colors.panel)
                .child(
                    div()
                        .font_weight(FontWeight::SEMIBOLD)
                        .say("Fill passwords with FactorSeal"),
                )
                .child(self.caption(CHROME))
                .child(
                    div()
                        .flex()
                        .gap_3()
                        .pt_1()
                        .child(dismiss.flex_1())
                        .child(enable.flex_1()),
                ),
        )
    }
}

impl Mobile {
    pub(super) fn start_autofill(&mut self, cx: &mut Context<Self>) {
        let Some(form) = self.autofill.as_ref() else {
            return;
        };
        if matches!(form.flow, Flow::Done) || self.busy || !self.unsealed() {
            return;
        }
        let site = form.site.clone();
        self.page = Page::Autofill;
        self.clear_inputs();
        self.notice = None;
        self.request(Request::Logins { site }, cx, |this, response, _, _| {
            if let Response::Logins { linked, mut others } = response
                && let Some(form) = &mut this.autofill
                && !matches!(form.flow, Flow::Done)
            {
                if matches!(form.flow, Flow::Save { .. }) {
                    others.clear();
                }
                form.accounts = Some(Accounts { linked, others });
            }
        });
    }

    pub(super) fn refresh_autofill(&mut self, cx: &mut Context<Self>) {
        if let Some(form) = &mut self.autofill {
            form.accounts = None;
            form.picker_scroll = None;
            if matches!(form.flow, Flow::Confirm { .. }) {
                form.flow = Flow::Choose;
            }
        }
        self.scroll = ScrollHandle::new();
        self.start_autofill(cx);
        self.message("Logins changed. Review the request again.");
    }

    fn finish_form(&mut self, username: Option<&str>, password: Option<&str>) {
        if let Some(form) = &mut self.autofill {
            if matches!(form.flow, Flow::Done) {
                return;
            }
            form.clear();
            self.clear_inputs();
            finish_autofill(username, password);
        }
    }

    pub(super) fn autofill_back(&mut self, cx: &mut Context<Self>) {
        if let Some(form) = &mut self.autofill
            && matches!(form.flow, Flow::Confirm { .. })
        {
            form.flow = Flow::Choose;
            if let Some(scroll) = form.picker_scroll.take() {
                self.scroll = scroll;
            }
            self.notice = None;
        } else if matches!(&self.autofill, Some(form) if matches!(form.flow,Flow::Choose))
            && !self.value(SEARCH, cx).is_empty()
        {
            self.inputs.remove(SEARCH);
            self.scroll.set_offset(Point::default());
        } else {
            self.finish_form(None, None);
        }
        cx.notify();
    }

    fn choose_login(&mut self, id: &str, consent: FillConsent, cx: &mut Context<Self>) {
        if self.busy || !self.unsealed() || self.epoch != EPOCH.load(Ordering::Acquire) {
            return;
        }
        let Some(form) = self.autofill.as_mut() else {
            return;
        };
        self.notice = None;
        if let Some(request) = form.select(id, consent) {
            self.request(request, cx, |this, response, _, _| {
                if let Response::Credentials { username, password } = response {
                    this.finish_form(Some(&username.0), Some(&password.0));
                }
            });
        } else if matches!(form.flow, Flow::Confirm { .. }) {
            form.picker_scroll = Some(std::mem::take(&mut self.scroll));
        }
        cx.notify();
    }

    fn save_login(&mut self, separate: bool, cx: &mut Context<Self>) {
        if let Some(request) = self
            .autofill
            .as_ref()
            .and_then(|form| form.save_request(separate))
        {
            self.request(request, cx, |this, response, _, _| {
                if matches!(response, Response::LoginSaved { .. }) {
                    this.finish_form(None, None);
                }
            });
        }
    }

    fn account_label(&self, login: &Login) -> Div {
        let title = if login.title.trim().is_empty() {
            "Login".to_owned()
        } else {
            activity::visible_text(&login.title)
        };
        div()
            .flex()
            .flex_col()
            .flex_1()
            .min_w_0()
            .gap_1()
            .child(
                div()
                    .font_weight(FontWeight::SEMIBOLD)
                    .child(breakable(&title)),
            )
            .when(!login.username.is_empty(), |row| {
                row.child(
                    div()
                        .text_sm()
                        .text_color(self.colors.muted)
                        .child(breakable(&activity::visible_text(&login.username))),
                )
            })
            .when_some(login.related_origin.as_ref(), |row, site| {
                row.child(
                    div()
                        .text_sm()
                        .text_color(self.colors.muted)
                        .child(breakable(&format!("Saved for {site}"))),
                )
            })
    }

    fn login_rows(
        &self,
        accounts: &Accounts,
        limit: usize,
        query: &str,
        cx: &mut Context<Self>,
    ) -> Div {
        let mut rows = div().flex().flex_col().gap_1();
        let mut visible = 0;
        for (heading, group) in [
            ("Linked logins", &accounts.linked),
            ("Other logins", &accounts.others),
        ] {
            let mut group_started = false;
            for login in group.iter().filter(|login| matches(login, query)) {
                if visible == limit {
                    return rows.child(self.button(
                        "more-logins",
                        "Show more",
                        |this, _, _| {
                            if let Some(form) = &mut this.autofill {
                                form.limit += BATCH;
                            }
                        },
                        cx,
                    ));
                }
                if !group_started {
                    rows = rows.child(
                        div()
                            .pt_2()
                            .pb_1()
                            .text_sm()
                            .text_color(self.colors.muted)
                            .child(heading),
                    );
                    group_started = true;
                }
                let id = login.id.clone();
                let line = self.colors.line;
                rows = rows.child(
                    div()
                        .id(format!("fill-{id}"))
                        .role(Role::Button)
                        .aria_label(format!("{}, {}, {heading}", login.title, login.username))
                        .flex()
                        .items_center()
                        .py_2()
                        .px_3()
                        .rounded_xl()
                        .gap_3()
                        .min_h(px(72.))
                        .bg(self.colors.panel)
                        .when(
                            !self.preferences.reduced_motion && !cx.reduce_motion(),
                            |r| {
                                r.relative()
                                    .child(self.contact_with_edges(cx, 0.75, 0.75))
                                    .transitions(|t| t.bg(Duration::from_millis(125)))
                            },
                        )
                        .active(move |s| s.bg(line))
                        .child(self.item_tile(Kind::Login).bg(self.colors.bg))
                        .child(self.account_label(login))
                        .on_click(cx.listener(move |this, _, window, cx| {
                            window.blur(cx);
                            this.choose_login(&id, FillConsent::Linked, cx);
                        })),
                );
                visible += 1;
            }
        }
        if visible == 0 {
            let empty = if query.is_empty() {
                "No saved logins with a password."
            } else {
                "No matching logins."
            };
            rows = rows.child(
                div()
                    .py_4()
                    .text_center()
                    .text_color(self.colors.muted)
                    .child(empty),
            );
        }
        rows
    }

    fn confirm_login(&self, login: &Login, remember: bool, cx: &mut Context<Self>) -> Div {
        let chosen = login.id.clone();
        let toggle = chosen.clone();
        div()
            .flex()
            .flex_col()
            .gap_3()
            .child(
                div()
                    .id("fill-login")
                    .role(Role::Label)
                    .aria_label(format!("{}, {}", login.title, login.username))
                    .flex()
                    .p_3()
                    .rounded_xl()
                    .items_center()
                    .gap_3()
                    .bg(self.colors.panel)
                    .child(self.item_tile(Kind::Login).bg(self.colors.bg))
                    .child(self.account_label(login)),
            )
            .child(self.caption(
                "This login isn’t linked here. Check the destination before sharing your password.",
            ))
            .child(self.check_option(
                "link-login",
                "Link for future fills",
                remember,
                move |this, _, _| {
                    if let Some(form) = &mut this.autofill
                        && let Flow::Confirm { id, remember } = &mut form.flow
                        && *id == toggle
                    {
                        *remember = !*remember;
                    }
                },
                cx,
            ))
            .child(self.primary(
                "confirm-fill",
                if remember {
                    "Link and fill"
                } else {
                    "Fill once"
                },
                move |this, _, cx| {
                    this.choose_login(
                        &chosen,
                        if remember {
                            FillConsent::Remember
                        } else {
                            FillConsent::Once
                        },
                        cx,
                    );
                },
                cx,
            ))
    }

    fn confirm_save(&self, form: &Autofill, username: &str, cx: &mut Context<Self>) -> Div {
        let choice = form.save_choice(username);
        let account = match &choice {
            Some(SaveChoice::Update(login)) => &login.username,
            _ => username,
        };
        let guessed = account != username;
        let account = if account.is_empty() {
            "No username"
        } else {
            account
        };
        let panel = div().flex().flex_col().gap_3().child(
            div()
                .p_4()
                .flex()
                .flex_col()
                .gap_1()
                .rounded_xl()
                .bg(self.colors.panel)
                .when_some(
                    match choice {
                        Some(SaveChoice::Update(login)) if !login.title.is_empty() => {
                            Some(&login.title)
                        }
                        _ => None,
                    },
                    |d, title| {
                        d.child(
                            div()
                                .pb_2()
                                .font_weight(FontWeight::SEMIBOLD)
                                .say(breakable(&activity::visible_text(title))),
                        )
                    },
                )
                .child(self.caption("Username"))
                .say(breakable(&activity::visible_text(account)))
                .child(self.caption("Password").pt_2())
                .child("••••••••"),
        );
        match choice {
            Some(SaveChoice::New) => panel.child(self.primary(
                "save-login",
                "Save login",
                |this, _, cx| this.save_login(false, cx),
                cx,
            )),
            Some(SaveChoice::Update(_)) => panel
                .say("This will replace the saved password for this login.")
                .child(self.primary(
                    "update-login",
                    "Update password",
                    |this, _, cx| this.save_login(false, cx),
                    cx,
                ))
                .when(guessed, |panel| {
                    panel.child(self.button(
                        "save-separately",
                        "Save as new login",
                        |this, _, cx| this.save_login(true, cx),
                        cx,
                    ))
                }),
            _ => panel.say("Several linked logins use this username. Open FactorSeal to choose which one to edit."),
        }
    }

    pub(super) fn autofill_header(&self, cx: &mut Context<Self>) -> Option<Div> {
        let form = self.autofill.as_ref()?;
        let flow = &form.flow;
        let title = match flow {
            Flow::Choose => "Choose a login",
            Flow::Confirm { .. } => "Share login?",
            Flow::Save { username, .. }
                if matches!(form.save_choice(&username.0), Some(SaveChoice::Update(_))) =>
            {
                "Update password?"
            }
            Flow::Save { .. } => "Save login?",
            Flow::Done => return None,
        };
        Some(
            div()
                .flex()
                .items_center()
                .flex_none()
                .mt_3()
                .min_h(px(56.))
                .pl_4()
                .pr_2()
                .gap_1()
                .when(matches!(flow, Flow::Confirm { .. }), |bar| {
                    bar.child(self.icon_button(
                        "choose-another",
                        "Back to logins",
                        controls::BACK,
                        |this, _, cx| this.autofill_back(cx),
                        cx,
                    ))
                })
                .child(
                    div()
                        .flex_1()
                        .min_w_0()
                        .text_xl()
                        .font_weight(FontWeight::SEMIBOLD)
                        .say(title),
                )
                .child(
                    self.button(
                        "cancel-autofill",
                        "Cancel",
                        |this, _, _| this.finish_form(None, None),
                        cx,
                    )
                    .bg(gpui::transparent_black()),
                ),
        )
    }

    pub(super) fn autofill_screen(&mut self, window: &mut Window, cx: &mut Context<Self>) -> Div {
        let Some(form) = self.autofill.as_ref() else {
            return div();
        };
        if matches!(form.flow, Flow::Done) {
            return div();
        }
        let panel = div().flex().flex_col().gap_3().w_full().child(
            div()
                .flex()
                .items_center()
                .gap_3()
                .py_2()
                .child(self.symbol_tile(controls::SHIELD))
                .child(
                    div()
                        .flex_1()
                        .min_w_0()
                        .flex()
                        .flex_col()
                        .child(
                            div()
                                .text_sm()
                                .text_color(self.colors.muted)
                                .say("Requested by"),
                        )
                        .child(
                            div()
                                .font_weight(FontWeight::SEMIBOLD)
                                .say(breakable(&form.destination())),
                        ),
                ),
        );
        let Some(accounts) = &form.accounts else {
            return if self.busy {
                panel.child(div().text_color(self.colors.muted).say("Loading logins…"))
            } else {
                panel.child(self.button(
                    "retry-logins",
                    "Try again",
                    |this, _, cx| this.start_autofill(cx),
                    cx,
                ))
            };
        };
        match &form.flow {
            Flow::Choose => {
                let query = self.value(SEARCH, cx).trim().to_lowercase();
                let rows = self.login_rows(accounts, form.limit, &query, cx);
                panel
                    .when(accounts.linked.len() + accounts.others.len() > 1, |p| {
                        p.child(self.input(SEARCH, "", "Search logins", false, window, cx))
                    })
                    .child(rows)
            }
            Flow::Confirm { id, remember } => panel.when_some(
                accounts.others.iter().find(|login| login.id == *id),
                |p, login| p.child(self.confirm_login(login, *remember, cx)),
            ),
            Flow::Save { username, .. } => panel.child(self.confirm_save(form, &username.0, cx)),
            Flow::Done => div(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn login(id: &str, related: Option<&str>) -> Login {
        Login {
            version: [7; 32],
            id: id.into(),
            title: "Sample".into(),
            username: "test@example.org".into(),
            related_origin: related.map(str::to_owned),
        }
    }

    fn choices() -> Autofill {
        let mut form =
            Autofill::parse(r#"{"site":{"web":"https://login.example.org"},"label":"Example"}"#)
                .unwrap();
        form.accounts = Some(Accounts {
            linked: vec![login("linked", None)],
            others: vec![
                login("parent", Some("https://example.org")),
                login("other", None),
            ],
        });
        form
    }

    #[test]
    fn destination_uses_the_exact_origin_or_package() {
        let web = Autofill::parse(r#"{"site":{"web":"https://LOGIN.example.org:8443/path"},"label":"different.example.org"}"#).unwrap();
        assert_eq!(web.destination(), "https://login.example.org:8443");
        let app = Autofill::parse(
            r#"{"site":{"app":"org.example.app"},"label":"Example (org.example.app)"}"#,
        )
        .unwrap();
        assert_eq!(app.destination(), "Example (org.example.app)");
        let spoofed =
            Autofill::parse(r#"{"site":{"app":"org.example.app"},"label":"Example\nOther"}"#)
                .unwrap();
        assert_eq!(spoofed.destination(), "org.example.app");
        for bad in [
            r#"{"site":{"web":"http://example.org"},"label":"Example"}"#,
            r#"{"site":{"app":"bad package"},"label":"Example"}"#,
            r#"{"site":{"app":"org.example.app"},"label":"Example","password":"value"}"#,
            r#"{"site":{"app":"org.example.app"},"label":"Example","username":"test","password":""}"#,
        ] {
            assert!(Autofill::parse(bad).is_none());
        }
    }

    #[test]
    fn picker_searches_labels_usernames_and_related_sites_together() {
        let candidate = login("parent", Some("https://accounts.example.org"));
        assert!(matches(&candidate, "sample test@ accounts"));
        assert!(!matches(&candidate, "sample notfound"));
        assert!(matches(&candidate, ""));
    }

    #[test]
    fn only_an_exact_link_can_fill_without_a_second_choice() {
        let mut form = choices();
        assert!(matches!(
            form.select("linked", FillConsent::Linked),
            Some(Request::Fill {
                consent: FillConsent::Linked,
                ..
            })
        ));
        assert!(form.select("missing", FillConsent::Linked).is_none());
        assert!(matches!(form.flow, Flow::Choose));
        for (id, permission) in [
            ("parent", FillConsent::Once),
            ("other", FillConsent::Remember),
        ] {
            let mut form = choices();
            assert!(form.select(id, permission).is_none());
            assert!(form.select(id, FillConsent::Linked).is_none());
            assert!(matches!(&form.flow, Flow::Confirm{id:chosen, remember:false} if chosen == id));
            assert!(form.select(id, FillConsent::Remember).is_none());
            if permission == FillConsent::Remember {
                if let Flow::Confirm { remember, .. } = &mut form.flow {
                    *remember = true;
                }
                assert!(form.select(id, FillConsent::Once).is_none());
            }
            assert!(form.select("linked", permission).is_none());
            assert!(matches!(form.select(id, permission),
                Some(Request::Fill { id: chosen, site: Site::Web(origin), consent, version: Some(version) }) if version == [7; 32] && chosen == id && origin == "https://login.example.org" && consent == permission));
            form.clear();
            assert!(form.select(id, permission).is_none());
        }
    }

    #[test]
    fn save_handles_password_only_forms_and_rejects_ambiguous_updates() {
        let mut form = Autofill::parse(r#"{"site":{"app":"org.example.app"},"label":"Example (org.example.app)","username":"","password":"demo"}"#).unwrap();
        assert!(form.save_request(false).is_none());
        form.accounts = Some(Accounts {
            linked: Vec::new(),
            others: Vec::new(),
        });
        assert!(
            matches!(form.save_request(false), Some(Request::SaveLogin { title, username, expected: Some(SaveTarget::New), .. }) if title == "Example" && username.0.is_empty())
        );
        assert!(form.select("linked", FillConsent::Linked).is_none());
        form.clear();
        assert!(form.save_request(false).is_none());

        let mut update = choices();
        update.flow = Flow::Save {
            username: Secret(Zeroizing::new("test@example.org".into())),
            password: Secret(Zeroizing::new("new value".into())),
        };
        assert!(
            matches!(update.save_request(false), Some(Request::SaveLogin {expected: Some(SaveTarget::Update(version)),..}) if version == [7; 32])
        );
        update
            .accounts
            .as_mut()
            .unwrap()
            .linked
            .push(login("duplicate", None));
        assert!(update.save_request(false).is_none());
    }

    #[test]
    fn a_password_change_without_a_username_offers_the_only_linked_login() {
        let mut form = choices();
        form.flow = Flow::Save {
            username: Secret(Zeroizing::new(String::new())),
            password: Secret(Zeroizing::new("new value".into())),
        };
        let target = |form: &Autofill, separate| match form.save_request(separate) {
            Some(Request::SaveLogin { expected, .. }) => expected,
            _ => None,
        };
        assert!(target(&form, false) == Some(SaveTarget::Update([7; 32])));
        assert!(target(&form, true) == Some(SaveTarget::New));
        form.accounts
            .as_mut()
            .unwrap()
            .linked
            .push(login("second", None));
        assert!(target(&form, false) == Some(SaveTarget::New));
    }
}
