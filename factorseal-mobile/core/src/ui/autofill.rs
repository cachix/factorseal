//! One Android autofill request. The destination comes from the system form,
//! never from a selected login or the app-supplied display name.
use super::*;
use crate::api::{FillConsent, Login, Site};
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
    Confirm(String),
    Save { username: Secret, password: Secret },
    Done,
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
                    self.flow = Flow::Confirm(id.to_owned());
                }
                return None;
            }
            (Flow::Confirm(chosen), FillConsent::Once | FillConsent::Remember) if chosen == id => {}
            _ => return None,
        }
        Some(Request::Fill {
            id: id.to_owned(),
            site: self.site.clone(),
            consent,
        })
    }

    fn matching_login(&self, username: &str) -> Option<usize> {
        Some(
            self.accounts
                .as_ref()?
                .linked
                .iter()
                .filter(|item| item.username == username)
                .count(),
        )
    }

    fn save_request(&self) -> Option<Request> {
        let Flow::Save { username, password } = &self.flow else {
            return None;
        };
        if self.matching_login(&username.0)? > 1 {
            return None;
        }
        Some(Request::SaveLogin {
            site: self.site.clone(),
            title: self.title.clone(),
            username: Secret(username.0.clone()),
            password: Secret(password.0.clone()),
        })
    }

    fn clear(&mut self) {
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
            && matches!(form.flow, Flow::Confirm(_))
        {
            form.flow = Flow::Choose;
            if let Some(scroll) = form.picker_scroll.take() {
                self.scroll = scroll;
            }
            self.notice = None;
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
        } else if matches!(form.flow, Flow::Confirm(_)) {
            form.picker_scroll = Some(std::mem::take(&mut self.scroll));
        }
        cx.notify();
    }

    fn save_login(&mut self, _: &mut Window, cx: &mut Context<Self>) {
        if let Some(request) = self.autofill.as_ref().and_then(Autofill::save_request) {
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
            login.title.clone()
        };
        div()
            .flex()
            .flex_col()
            .flex_1()
            .min_w_0()
            .gap_1()
            .child(div().font_weight(FontWeight::SEMIBOLD).child(title))
            .when(!login.username.is_empty(), |row| {
                row.child(
                    div()
                        .text_sm()
                        .text_color(self.colors.muted)
                        .child(login.username.clone()),
                )
            })
            .when_some(login.related_origin.as_ref(), |row, site| {
                row.child(
                    div()
                        .text_sm()
                        .text_color(self.colors.muted)
                        .child(format!("Saved for {site}")),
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
                        .min_h(px(60.))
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

    fn confirm_login(&self, login: &Login, cx: &mut Context<Self>) -> Div {
        let once = login.id.clone();
        let link = login.id.clone();
        div()
            .flex()
            .flex_col()
            .gap_3()
            .child(
                div()
                    .flex()
                    .p_3()
                    .rounded_xl()
                    .items_center()
                    .gap_3()
                    .bg(self.colors.panel)
                    .child(self.item_tile(Kind::Login).bg(self.colors.bg))
                    .child(self.account_label(login)),
            )
            .child(div().text_sm().text_color(self.colors.muted).child(
                "This login isn’t linked here. Check the destination before sharing your password.",
            ))
            .child(self.primary(
                "fill-once",
                "Fill once",
                move |this, _, cx| this.choose_login(&once, FillConsent::Once, cx),
                cx,
            ))
            .child(self.button(
                "fill-link",
                "Fill and link",
                move |this, _, cx| this.choose_login(&link, FillConsent::Remember, cx),
                cx,
            ))
            .child(
                div()
                    .text_sm()
                    .text_color(self.colors.muted)
                    .child("Linking adds this destination to the saved login for future fills."),
            )
            .child(
                self.button(
                    "choose-another",
                    "Choose another login",
                    |this, _, cx| this.autofill_back(cx),
                    cx,
                )
                .bg(gpui::transparent_black()),
            )
    }

    fn confirm_save(&self, form: &Autofill, username: &str, cx: &mut Context<Self>) -> Div {
        let account = if username.is_empty() {
            "No username"
        } else {
            username
        };
        let panel = div().flex().flex_col().gap_3().child(
            div()
                .p_4()
                .flex()
                .flex_col()
                .gap_1()
                .rounded_xl()
                .bg(self.colors.panel)
                .child(
                    div()
                        .text_sm()
                        .text_color(self.colors.muted)
                        .child("Username"),
                )
                .child(account.to_owned())
                .child(
                    div()
                        .pt_2()
                        .text_sm()
                        .text_color(self.colors.muted)
                        .child("Password"),
                )
                .child("••••••••"),
        );
        match form.matching_login(username) {
            Some(0) => panel.child(self.primary("save-login", "Save login", Self::save_login, cx)),
            Some(1) => panel.child("A linked login already uses this username. Update its saved password?")
                .child(self.primary("update-login", "Update password", Self::save_login, cx)),
            _ => panel.child("Several linked logins use this username. Open FactorSeal to choose which one to edit."),
        }
    }

    pub(super) fn autofill_screen(&mut self, window: &mut Window, cx: &mut Context<Self>) -> Div {
        let Some(form) = self.autofill.as_ref() else {
            return div();
        };
        let heading = match form.flow {
            Flow::Choose => "Choose a login",
            Flow::Confirm(_) => "Share this login?",
            Flow::Save { .. } => "Save login?",
            Flow::Done => return div(),
        };
        let panel = div()
            .flex()
            .flex_col()
            .gap_3()
            .w_full()
            .child(
                div()
                    .flex()
                    .items_center()
                    .justify_between()
                    .gap_2()
                    .child(
                        div()
                            .text_xl()
                            .font_weight(FontWeight::SEMIBOLD)
                            .child(heading),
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
            .child(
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
                                    .child("Requested by"),
                            )
                            .child(
                                div()
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .child(form.destination()),
                            ),
                    ),
            );
        let Some(accounts) = &form.accounts else {
            return if self.busy {
                panel.child(div().text_color(self.colors.muted).child("Loading logins…"))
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
            Flow::Confirm(id) => panel.when_some(
                accounts.others.iter().find(|login| login.id == *id),
                |p, login| p.child(self.confirm_login(login, cx)),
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
            assert!(matches!(&form.flow, Flow::Confirm(chosen) if chosen == id));
            assert!(form.select("linked", permission).is_none());
            assert!(matches!(form.select(id, permission),
                Some(Request::Fill { id: chosen, site: Site::Web(origin), consent }) if chosen == id && origin == "https://login.example.org" && consent == permission));
            form.clear();
            assert!(form.select(id, permission).is_none());
        }
    }

    #[test]
    fn save_handles_password_only_forms_and_rejects_ambiguous_updates() {
        let mut form = Autofill::parse(r#"{"site":{"app":"org.example.app"},"label":"Example (org.example.app)","username":"","password":"demo"}"#).unwrap();
        assert!(form.save_request().is_none());
        form.accounts = Some(Accounts {
            linked: Vec::new(),
            others: Vec::new(),
        });
        assert!(
            matches!(form.save_request(), Some(Request::SaveLogin { title, username, .. }) if title == "Example" && username.0.is_empty())
        );
        assert!(form.select("linked", FillConsent::Linked).is_none());
        form.clear();
        assert!(form.save_request().is_none());

        let mut update = choices();
        update.flow = Flow::Save {
            username: Secret(Zeroizing::new("test@example.org".into())),
            password: Secret(Zeroizing::new("new value".into())),
        };
        assert!(update.save_request().is_some());
        update
            .accounts
            .as_mut()
            .unwrap()
            .linked
            .push(login("duplicate", None));
        assert!(update.save_request().is_none());
    }
}
