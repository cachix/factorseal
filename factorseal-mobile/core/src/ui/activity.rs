use super::*;
use crate::api::Requester;
use jiff::{Zoned, tz::TimeZone};
#[path = "../../../../platform/gpui/activity_text.rs"]
mod activity_text;
pub(super) use activity_text::visible_text;
use activity_text::{day_label, website_host, zoned};

pub(super) struct Log {
    groups: Vec<Group>,
    expanded: Option<usize>,
    denied_only: bool,
}
struct Group {
    day: String,
    access: Access,
    reads: Vec<(String, u32)>,
    count: u64,
}

fn requester(entry: &Access) -> String {
    visible_text(match entry.requester {
        Requester::Program => entry.name.rsplit('/').next().unwrap_or_default(),
        Requester::Website | Requester::Browser => website_host(&entry.name),
        Requester::App => &entry.name,
    })
}

pub(super) fn modified_label(at: u64) -> Option<String> {
    let zone = TimeZone::system();
    let today = Zoned::now().with_time_zone(zone.clone());
    let day = day_label(&zoned(at, &zone)?, &today);
    Some(match day.as_str() {
        "Today" | "Yesterday" => format!("Modified {}", day.to_lowercase()),
        _ => format!("Modified on {day}"),
    })
}

impl Log {
    pub(super) fn is_empty(&self) -> bool {
        self.groups.is_empty()
    }

    pub(super) fn len(&self) -> usize {
        self.groups.len()
    }

    fn visible(&self) -> impl Iterator<Item = (usize, &Group)> {
        self.groups
            .iter()
            .enumerate()
            .filter(|(_, g)| !self.denied_only || !g.access.allowed)
    }
}
impl From<Vec<Access>> for Log {
    fn from(entries: Vec<Access>) -> Self {
        let zone = TimeZone::system();
        let today = Zoned::now().with_time_zone(zone.clone());
        let mut groups = Vec::new();
        let mut positions = HashMap::new();
        for entry in entries {
            let Some(at) = zoned(entry.at, &zone) else {
                continue;
            };
            let key = (
                at.date(),
                entry.requester,
                entry.name.clone(),
                entry.item.clone(),
                entry.allowed,
            );
            let count = entry.count;
            let index = *positions.entry(key).or_insert_with(|| {
                groups.push(Group {
                    day: day_label(&at, &today),
                    access: entry,
                    reads: vec![],
                    count: 0,
                });
                groups.len() - 1
            });
            let group = &mut groups[index];
            group.count += u64::from(count);
            group
                .reads
                .push((at.strftime("%H:%M:%S").to_string(), count));
        }
        Self {
            groups,
            expanded: None,
            denied_only: false,
        }
    }
}

impl Mobile {
    pub(super) fn activity_screen(&self, log: &Log, cx: &mut Context<Self>) -> Div {
        let mut list = div().flex().flex_col().gap_3();
        if log.groups.is_empty() {
            return list.child(
                div()
                    .flex()
                    .flex_col()
                    .items_center()
                    .gap_3()
                    .pt_12()
                    .px_4()
                    .text_center()
                    .child(self.symbol_tile(controls::CLOCK))
                    .child(
                        div()
                            .text_xl()
                            .font_weight(FontWeight::SEMIBOLD)
                            .child("No activity yet"),
                    )
                    .child(
                        div()
                            .text_color(self.colors.muted)
                            .child("Vault access requests will appear here."),
                    ),
            );
        }
        list = list.child(self.segments(
            "activity-filter",
            ["All", "Denied"],
            usize::from(log.denied_only),
            |this, index, _, _| {
                if let Page::Activity(log) = &mut this.page {
                    log.denied_only = index == 1;
                    log.expanded = None;
                    this.scroll.set_offset(Point::default());
                }
            },
            cx,
        ));
        if log.visible().next().is_none() {
            return list.child(self.caption("No denied requests."));
        }
        let mut day = "";
        for (index, group) in log.visible() {
            if group.day != day {
                day = &group.day;
                list = list.child(
                    div()
                        .pt_2()
                        .text_sm()
                        .font_weight(FontWeight::SEMIBOLD)
                        .text_color(self.colors.muted)
                        .child(day.to_owned()),
                );
            }
            let entry = &group.access;
            let item = self
                .items
                .iter()
                .find(|s| Some(&s.id) == entry.item.as_ref());
            let expanded = log.expanded == Some(index);
            list = list.child(self.activity_row(group, index, expanded, item, cx));
            if expanded {
                list = list.child(self.activity_detail(group, item, cx));
            }
        }
        list
    }
}

impl Group {
    fn outcome(&self) -> String {
        let state = if self.access.allowed {
            "Allowed"
        } else {
            "Denied"
        };
        if self.count == 1 {
            state.to_owned()
        } else {
            format!("{state} {} times", self.count)
        }
    }

    // Reads come newest first.
    fn time(&self) -> &str {
        &self.reads[0].0[..5]
    }
}

impl Mobile {
    pub(super) fn recent_rows(&self, log: &Log, count: usize) -> Vec<Div> {
        let row = |group: &Group| {
            div()
                .flex()
                .gap_3()
                .justify_between()
                .child(
                    div()
                        .min_w_0()
                        .flex_1()
                        .child(div().truncate().child(requester(&group.access)))
                        .child(
                            div()
                                .text_sm()
                                .text_color(self.outcome_color(group))
                                .child(group.outcome()),
                        ),
                )
                .child(
                    div()
                        .flex_none()
                        .text_sm()
                        .text_color(self.colors.muted)
                        .child(format!("{}, {}", group.day, group.time())),
                )
        };
        log.groups.iter().take(count).map(row).collect()
    }

    fn outcome_color(&self, group: &Group) -> Hsla {
        if group.access.allowed {
            self.colors.green
        } else {
            self.colors.red
        }
    }

    fn activity_detail(
        &self,
        group: &Group,
        item: Option<&Summary>,
        cx: &mut Context<Self>,
    ) -> Div {
        let entry = &group.access;
        let state = if entry.allowed { "Allowed" } else { "Denied" };
        let mut detail = div()
            .flex()
            .flex_col()
            .gap_2()
            .px_3()
            .child(
                div()
                    .text_sm()
                    .text_color(self.colors.muted)
                    .child(match entry.requester {
                        Requester::Website => "Website",
                        Requester::Browser => "Browser",
                        Requester::App => "App",
                        Requester::Program => "Program",
                    }),
            )
            .child(div().child(breakable(&visible_text(&entry.name))))
            .child(
                div()
                    .pt_1()
                    .text_sm()
                    .text_color(self.colors.muted)
                    .child("Local time"),
            );
        for (time, count) in &group.reads {
            let label = if *count == 1 {
                state.to_owned()
            } else {
                format!("{state} {count} times")
            };
            detail = detail.child(
                div()
                    .flex()
                    .justify_between()
                    .text_sm()
                    .text_color(self.colors.muted)
                    .child(time.clone())
                    .child(label),
            );
        }
        if let Some(item) = item {
            let id = item.id.clone();
            detail = detail.child(self.button(
                "open-requested-item",
                "Open item",
                move |this, _, cx| this.open_item(id.clone(), cx),
                cx,
            ));
        }
        detail
    }

    fn activity_row(
        &self,
        group: &Group,
        index: usize,
        expanded: bool,
        item: Option<&Summary>,
        cx: &mut Context<Self>,
    ) -> Stateful<Div> {
        let entry = &group.access;
        let title = item.map_or_else(
            || {
                if entry.item.is_some() {
                    "Deleted item".to_owned()
                } else {
                    "Vault".to_owned()
                }
            },
            |i| visible_text(&i.title),
        );
        let color = self.outcome_color(group);
        let outcome = group.outcome();
        let name = requester(entry);
        self.button_surface(
            ("activity", index),
            format!("{title}, {name}, {outcome}"),
            gpui::Corners::all(0.75),
            move |this, _, _| {
                if let Page::Activity(log) = &mut this.page {
                    log.expanded = (!expanded).then_some(index);
                }
            },
            cx,
        )
        .w_full()
        .p_3()
        .gap_2()
        .child(
            div()
                .flex_1()
                .min_w_0()
                .flex()
                .flex_col()
                .gap_1()
                .child(
                    div()
                        .truncate()
                        .font_weight(FontWeight::SEMIBOLD)
                        .child(title),
                )
                .child(div().truncate().text_sm().child(name))
                .child(div().text_sm().text_color(color).child(outcome)),
        )
        .child(
            div()
                .text_sm()
                .text_color(self.colors.muted)
                .child(group.time().to_owned()),
        )
        .child(
            svg()
                .size(px(15.))
                .text_color(self.colors.muted)
                .data(if expanded {
                    controls::DOWN
                } else {
                    access::CHEVRON
                }),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn read(name: &str, at: u64, allowed: bool) -> Access {
        Access {
            at,
            count: 2,
            allowed,
            requester: Requester::App,
            name: name.into(),
            item: Some("id".into()),
        }
    }
    #[test]
    fn names_remove_control_characters_and_format_the_requester() {
        let mut entry = read("Test\u{202e}\n  app\u{7}", 0, true);
        assert_eq!(requester(&entry), "Test app");
        entry.requester = Requester::Program;
        entry.name = "/bin/client".into();
        assert_eq!(requester(&entry), "client");
        entry.requester = Requester::Website;
        entry.name = "https://example.invalid/".into();
        assert_eq!(requester(&entry), "example.invalid");
    }
    #[test]
    fn a_change_date_reads_as_a_sentence() {
        let now = u64::try_from(Zoned::now().timestamp().as_second()).unwrap();
        assert_eq!(modified_label(now).unwrap(), "Modified today");
        let old = modified_label(1_600_000_000).unwrap();
        assert!(old.starts_with("Modified on ") && old.ends_with("September 2020"));
        assert!(modified_label(u64::MAX).is_none());
    }
    #[test]
    fn repeated_reads_keep_times_separate_from_denials_and_other_days() {
        let mut log = Log::from(vec![
            read("client", 1_800_000_000, true),
            read("client", 1_800_000_000, false),
            read("client", 1_800_000_000, true),
            read("client", 1_799_827_200, true),
        ]);
        assert_eq!(log.groups.len(), 3);
        assert_eq!(log.groups[0].count, 4);
        assert_eq!(log.groups[0].reads.len(), 2);
        assert_eq!(log.groups[1].count, 2);
        log.denied_only = true;
        let mut filtered = log.visible();
        let (index, group) = filtered.next().unwrap();
        assert_eq!(index, 1);
        assert!(!group.access.allowed);
        assert!(filtered.next().is_none());
    }
}
