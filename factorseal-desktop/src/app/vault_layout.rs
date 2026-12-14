use gpui::Focusable as _;
use gpui_component::{IndexPath, command::Command, popover::Popover};

use super::*;

impl DesktopView {
    pub(super) fn current_list(&self) -> Option<VaultSelection> {
        if self.settings_open {
            None
        } else {
            list_selection(self.selected_vault_item.as_ref())
        }
    }

    pub(super) fn shown_list(&self, compact: bool) -> Option<VaultSelection> {
        self.current_list()
            .filter(|_| !(compact && self.shows_single_item()))
    }

    pub(super) fn shows_single_item(&self) -> bool {
        if self.on_section_page() {
            return self.section_opened;
        }
        match &self.selected_vault_item {
            Some(VaultSelection::Entry(_)) => true,
            Some(VaultSelection::PersonalSecrets) => self.personal_panel == PersonalPanel::NewItem,
            _ => false,
        }
    }

    pub(super) fn list_header(title: &'static str) -> Div {
        h_flex()
            .flex_none()
            .w_full()
            .pt_7()
            .pb_3()
            .items_center()
            .justify_between()
            .gap_3()
            .px_4()
            .child(
                div()
                    .min_w_0()
                    .min_h_8()
                    .flex()
                    .items_center()
                    .text_heading()
                    .font_semibold()
                    .child(div().min_w_0().truncate().child(title)),
            )
    }

    pub(super) fn list_row(
        id: impl Into<gpui::ElementId>,
        selected: bool,
        cx: &App,
    ) -> gpui::Stateful<Div> {
        let theme = cx.theme();
        h_flex()
            .id(id)
            .relative()
            .flex_none()
            .mx_2()
            .my_0p5()
            .items_center()
            .gap_2p5()
            .px_2()
            .py_2()
            .rounded_lg()
            .fill_control(selected, cx)
            .when(!selected, |row| {
                row.hover(|style| style.bg(theme.list_hover))
            })
            .tab_stop(false)
            .when(selected, |row| {
                let fill = if crate::appearance::current(cx).theme
                    == crate::appearance::Choice::FactorSeal
                {
                    if theme.is_dark() {
                        gpui::white()
                    } else {
                        gpui::black()
                    }
                } else {
                    theme.primary
                };
                row.bg(fill).text_color(theme.primary_foreground)
            })
    }

    pub(super) fn render_sidebar_brand(
        full_width: bool,
        cx: &mut Context<Self>,
    ) -> impl IntoElement {
        h_flex()
            .flex_none()
            .px_3()
            .pt_5()
            .items_center()
            .child(
                breadcrumb::crumb_link("vault-home", "Back to your vault", cx)
                    .h_flex()
                    .flex_1()
                    .min_w_0()
                    .mx_0()
                    .px_0()
                    .items_center()
                    .gap_1()
                    .child(Self::sidebar_mark(cx))
                    .child(
                        div()
                            .min_w_0()
                            .truncate()
                            .text_heading()
                            .font_semibold()
                            .child("FactorSeal"),
                    )
                    .on_click(cx.listener(|view, _, _, cx| view.show_vault_browser(cx))),
            )
            .when(!full_width, |row| row.child(Self::sidebar_toggle(cx)))
    }

    pub(super) fn render_sidebar_nav(&self, rail: bool, cx: &mut Context<Self>) -> Div {
        let muted = cx.theme().muted_foreground;
        let selected = |selection: &VaultSelection| {
            !self.settings_open && self.selected_vault_item.as_ref() == Some(selection)
        };
        let page = |id: &'static str,
                    icon: NavigationIcon,
                    name: &'static str,
                    selection: VaultSelection| {
            let disabled = self.transfer_busy
                && matches!(
                    selection,
                    VaultSelection::TransferCredentials | VaultSelection::BackupVault
                );
            let current = selected(&selection);
            sidebar_item(id, current, cx)
                .when(disabled, |item| item.text_color(muted))
                .map(|row| Self::navigation_label(row, rail, icon, name, current))
                .on_click(cx.listener(move |view, _, _, cx| {
                    view.select_vault_item(selection.clone(), cx);
                }))
        };
        v_flex()
            .flex_none()
            .gap_1()
            .px_3()
            .child(page(
                "vault-devices",
                NavigationIcon::Network,
                "Devices",
                VaultSelection::Devices,
            ))
            .child(page(
                "vault-activity",
                NavigationIcon::Clock,
                "Activity",
                VaultSelection::Activity,
            ))
            .child(page(
                "transfer-credentials",
                NavigationIcon::Transfer,
                "Transfer credentials",
                VaultSelection::TransferCredentials,
            ))
            .child(page(
                "backup-vault",
                NavigationIcon::Drive,
                "Back up vault",
                VaultSelection::BackupVault,
            ))
            .child(
                sidebar_item("open-settings", self.settings_open, cx)
                    .map(|row| {
                        Self::navigation_label(
                            row,
                            rail,
                            NavigationIcon::Settings,
                            "Settings",
                            self.settings_open,
                        )
                    })
                    .on_click(cx.listener(|view, _, _, cx| view.open_settings(cx))),
            )
    }

    pub(super) fn render_sidebar_footer(&self, cx: &mut Context<Self>) -> Div {
        let Snapshot::Unsealed {
            idle_deadline,
            absolute_deadline,
            owned,
            ..
        } = &self.snapshot
        else {
            return div();
        };
        let theme = cx.theme().clone();
        let tooltip =
            format!("Idle deadline: {idle_deadline}\nAbsolute deadline: {absolute_deadline}");
        let rail = self.panes.collapsed();
        h_flex()
            .flex_none()
            .items_center()
            .justify_between()
            .mx_3()
            .h(rems(49. / 16.))
            .border_t_1()
            .border_color(theme.sidebar_border)
            .child(
                h_flex()
                    .id("seal-vault")
                    .role(gpui::Role::Button)
                    .aria_label("Seal vault")
                    .flex_none()
                    .h_9()
                    .px_3()
                    .gap_2()
                    .items_center()
                    .rounded_lg()
                    .when(*owned, |button| {
                        button
                            .fill_control(false, cx)
                            .on_click(cx.listener(|view, _, _, cx| view.seal(cx)))
                    })
                    .when(!*owned, |button| button.opacity(0.5))
                    .child(NavigationIcon::Lock.render(false))
                    .when(!rail, |button| button.child("Seal"))
                    .tooltip(|window, cx| Tooltip::new("Seal vault").build(window, cx)),
            )
            .when(!rail, |bar| {
                bar.child(
                    h_flex()
                        .id("unsealed-status")
                        .pr_3()
                        .min_w_0()
                        .items_center()
                        .gap_2()
                        .child(div().flex_none().size_2().rounded_full().bg(theme.success))
                        .child(div().min_w_0().truncate().child("Unsealed"))
                        .tooltip(move |window, cx| Tooltip::new(tooltip.clone()).build(window, cx)),
                )
            })
    }

    fn render_list_header(
        &self,
        list: &VaultSelection,
        contents: &VaultContents,
        cx: &mut Context<Self>,
    ) -> Div {
        if let VaultSelection::Category(kind) = list {
            Self::list_header(category_guidance(*kind).title)
        } else {
            let has_items = contents.entries.iter().any(is_personal_secret);
            Self::list_header("Personal secrets").when(has_items, |header| {
                header.child(self.render_new_item_menu(cx))
            })
        }
    }

    fn render_new_item_menu(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let menu = self.new_item_menu.clone();
        let opened = menu.clone();
        let view = cx.entity().downgrade();
        Popover::new("new-item-menu")
            .anchor(gpui::Anchor::TopRight)
            .offset(px(6.))
            .w(rems(248. / 16.))
            .p_0()
            .track_focus(&menu.focus_handle(cx))
            .on_open_change(move |open, window, cx| {
                if *open {
                    opened.update(cx, |menu, cx| {
                        menu.set_query("", window, cx);
                        if menu.matched_count() > 0 {
                            menu.set_selected_index(Some(IndexPath::default()), window, cx);
                        }
                    });
                }
            })
            .trigger(
                button("new-personal-secret")
                    .flex_none()
                    .ghost()
                    .icon(IconName::Plus)
                    .tooltip("New item"),
            )
            .content(move |_, _, cx| {
                let popover = cx.entity().downgrade();
                let view = view.clone();
                let choices = Command::new(&menu)
                    .bordered(false)
                    .rounded(cx.theme().radius_lg)
                    .max_h(rems(26.))
                    .placeholder("Type to filter")
                    .items(PersonalSecretKind::ALL.into_iter().map(|kind| {
                        let shortcut = (kind == PersonalSecretKind::Login)
                            .then(|| Box::new(shortcuts::NewLogin) as Box<dyn gpui::Action>);
                        shortcuts::palette_row(
                            personal_kind_icon(kind).outline(),
                            kind.label(),
                            None,
                            shortcut,
                        )
                    }))
                    .separator()
                    .item(shortcuts::palette_row(
                        Glyph::Transfer.into(),
                        "Import from another app",
                        None,
                        None,
                    ))
                    .on_confirm(move |index, window, cx| {
                        let _ = popover.update(cx, |popover, cx| popover.dismiss(window, cx));
                        let _ = view.update(cx, |view, cx| {
                            match PersonalSecretKind::ALL.get(index.row) {
                                Some(kind) => view.new_personal_item(*kind, cx),
                                None => view.show_import(cx),
                            }
                        });
                    });
                div()
                    .on_action(cx.listener(|popover, _: &shortcuts::NewLogin, window, cx| {
                        popover.dismiss(window, cx);
                        cx.propagate();
                    }))
                    .child(choices)
            })
    }

    fn render_list_rows(
        &self,
        list: &VaultSelection,
        contents: &VaultContents,
        cx: &mut Context<Self>,
    ) -> Div {
        let entries: Vec<_> = if let VaultSelection::Category(kind) = list {
            category_entries(&contents.entries, *kind).collect()
        } else {
            sorted_personal_entries(&contents.entries, "")
        };
        if !entries.is_empty() {
            return self.render_entry_rows(&entries, "", cx);
        }
        let icon = Self::empty_list_icon(cx);
        if matches!(list, VaultSelection::Category(_)) {
            Self::empty_state(icon, "No items yet", "Follow the steps to add one.", cx)
        } else {
            Self::empty_state(
                icon,
                "No personal secrets yet",
                "Add a login or a note, or import from another password manager.",
                cx,
            )
            .child(self.render_empty_vault_actions(cx))
        }
    }

    fn render_search_results(&self, contents: &VaultContents, cx: &mut Context<Self>) -> Div {
        let theme = cx.theme().clone();
        let query = self.search_query(cx);
        let results = search_results(&contents.entries, &query);
        let result_count: usize = results.iter().map(|(_, entries)| entries.len()).sum();
        let cursor = self.search_cursor.min(result_count.saturating_sub(1));
        let mut list = v_flex()
            .id("vault-search-results")
            .size_full()
            .overflow_y_scroll()
            .track_scroll(&self.search_scroll);
        let mut first_index = 0;
        for (group_index, (title, entries)) in results.iter().enumerate() {
            for (index, entry) in entries.iter().enumerate() {
                let row_index = first_index + index;
                let selected = is_selected_entry(self.selected_vault_item.as_ref(), entry);
                let row = self
                    .render_entry_row(entry, &query, cx)
                    .when(row_index == cursor, |row| row.keyboard_cursor(selected, cx));
                list = list.child(
                    v_flex()
                        .flex_none()
                        .when(index == 0, |group| {
                            group.child(
                                div()
                                    .px_4()
                                    .pb_2()
                                    .when(group_index > 0, gpui::Styled::pt_4)
                                    .when(group_index == 0, gpui::Styled::pt_3)
                                    .text_caption()
                                    .font_semibold()
                                    .text_color(theme.muted_foreground)
                                    .child(highlighted_text(
                                        (*title).to_owned(),
                                        &query,
                                        false,
                                        &theme,
                                    )),
                            )
                        })
                        .child(row),
                );
            }
            first_index += entries.len();
        }
        if results.is_empty() {
            list = list.child(self.render_entry_rows(&[], &query, cx).flex_none());
        }
        v_flex()
            .size_full()
            .child(
                Self::list_header("Search results").child(
                    div()
                        .flex_none()
                        .px_2()
                        .py(rems(2. / 16.))
                        .rounded_full()
                        .bg(theme.muted)
                        .text_body()
                        .text_color(theme.muted_foreground)
                        .child(format!(
                            "{result_count} {}",
                            if result_count == 1 { "item" } else { "items" }
                        )),
                ),
            )
            .child(
                div()
                    .relative()
                    .flex_1()
                    .min_h_0()
                    .child(list)
                    .vertical_scrollbar(&self.search_scroll),
            )
    }

    fn render_detail_pane(&self, contents: &VaultContents, cx: &mut Context<Self>) -> Div {
        let scrolls_itself = match &self.selected_vault_item {
            Some(VaultSelection::PersonalSecrets) => self.personal_panel == PersonalPanel::NewItem,
            Some(VaultSelection::Entry(entry)) => is_personal_secret(entry),
            _ => false,
        };
        let detail = self.render_vault_detail(contents, cx);
        div().flex_1().min_w_0().min_h_0().h_full().map(|pane| {
            if scrolls_itself {
                pane.child(
                    div()
                        .id("vault-detail")
                        .size_full()
                        .overflow_hidden()
                        .child(detail),
                )
            } else {
                pane.child(self.scroll_detail(detail))
            }
        })
    }

    fn render_vault_main(
        &self,
        contents: &VaultContents,
        compact: bool,
        cx: &mut Context<Self>,
    ) -> Div {
        if self.on_section_page() {
            return self.render_section_layout(compact, cx);
        }
        if self.showing_search_results(cx) {
            return if compact && self.shows_single_item() {
                self.render_detail_pane(contents, cx)
            } else if compact {
                div()
                    .flex_1()
                    .min_w_0()
                    .min_h_0()
                    .h_full()
                    .child(self.render_search_results(contents, cx))
            } else {
                h_flex()
                    .flex_1()
                    .min_w_0()
                    .h_full()
                    .child(
                        self.list_pane(cx)
                            .child(self.render_search_results(contents, cx)),
                    )
                    .child(self.render_detail_pane(contents, cx))
            };
        }
        match self.shown_list(compact) {
            None => self.render_detail_pane(contents, cx),
            Some(list) if compact => div().flex_1().min_w_0().min_h_0().h_full().child(
                self.scroll_list(
                    v_flex()
                        .w_full()
                        .child(self.render_list_header(&list, contents, cx))
                        .child(self.render_list_rows(&list, contents, cx))
                        .child(self.render_vault_detail(contents, cx)),
                ),
            ),
            Some(list) => h_flex()
                .flex_1()
                .min_w_0()
                .h_full()
                .child(
                    self.list_pane(cx).child(
                        v_flex()
                            .size_full()
                            .child(self.render_list_header(&list, contents, cx))
                            .child(div().flex_1().min_h_0().child(
                                self.scroll_list(self.render_list_rows(&list, contents, cx)),
                            )),
                    ),
                )
                .child(self.render_detail_pane(contents, cx)),
        }
    }

    pub(super) fn render_vault_back(&self, search: bool, cx: &mut Context<Self>) -> Div {
        h_flex()
            .w_full()
            .flex_none()
            .items_center()
            .when_else(search, gpui::Styled::px_4, gpui::Styled::px_6)
            .pt_2()
            .gap_2()
            .child(
                controls::back_button("vault-back", cx).on_click(cx.listener(
                    |view, _, window, cx| {
                        if view.showing_search_results(cx) && !view.shows_single_item() {
                            view.clear_vault_search(window, cx);
                        } else {
                            view.show_vault_parent(cx);
                        }
                    },
                )),
            )
            .when(search, |row| {
                row.child(div().flex_1().min_w_0().child(self.render_vault_search(cx)))
            })
    }

    pub(super) fn render_unsealed(
        &self,
        contents: &VaultContents,
        errors: (Option<&str>, Option<&str>),
        compact: bool,
        single_pane: bool,
        cx: &mut Context<Self>,
    ) -> Div {
        let theme = cx.theme().clone();
        let (contents_error, error) = errors;
        let panes = vault_panes(
            single_pane,
            self.settings_open
                || self.selected_vault_item.is_some()
                || self.showing_search_results(cx),
        );
        let back = panes == VaultPanes::Main || compact && self.shows_single_item();
        let vault = h_flex()
            .size_full()
            .when(panes != VaultPanes::Main, |vault| {
                vault.child(self.sidebar_pane(contents, panes == VaultPanes::Sidebar, cx))
            })
            .when(panes != VaultPanes::Sidebar, |vault| {
                let page = v_flex()
                    .size_full()
                    .when(back, |main| {
                        main.child(self.render_vault_back(panes == VaultPanes::Main, cx))
                    })
                    .child(
                        h_flex()
                            .flex_1()
                            .min_h_0()
                            .w_full()
                            .child(self.render_vault_main(contents, compact, cx)),
                    )
                    .when_some(contents_error.map(str::to_owned), |main, error| {
                        main.child(
                            div()
                                .flex_none()
                                .px_6()
                                .py_3()
                                .text_color(theme.danger)
                                .child(format!("Could not load vault contents: {error}")),
                        )
                    })
                    .when_some(error.map(str::to_owned), |main, error| {
                        main.child(
                            div()
                                .flex_none()
                                .px_6()
                                .py_3()
                                .text_color(theme.danger)
                                .child(error),
                        )
                    });
                vault.child(
                    div()
                        .flex_1()
                        .min_w_0()
                        .h_full()
                        .overflow_hidden()
                        .bg(theme.popover)
                        .child(page),
                )
            });
        self.track_resize(vault.relative(), cx)
            .when(self.qr_target().is_some(), |vault| {
                vault.child(Self::qr_drop_zone(cx))
            })
    }
}
