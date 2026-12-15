use std::{
    sync::atomic::{AtomicU64, Ordering},
    time::Duration,
};

use gpui::{Animation, AnimationExt as _, relative};
use gpui_component::Icon;
use web_time::Instant;

use super::*;

const CLIPBOARD_CLEAR_DELAY: Duration = Duration::from_secs(30);
const COPY_STATUS_DURATION: Duration = Duration::from_secs(2);

#[derive(Clone, Copy, Eq, PartialEq)]
pub(super) enum CopiedField {
    Saved(usize),
}

pub(super) struct PersonalCopy {
    field: CopiedField,
    generation: u64,
    copy: u64,
    at: Instant,
    cleared: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum CopyStatus {
    Copied,
    Clears(u64),
    Cleared,
}

pub(super) fn can_generate_value(
    kind: PersonalSecretKind,
    field_type: &PersonalFieldType,
    id: &str,
) -> bool {
    *field_type == PersonalFieldType::Concealed
        && (kind == PersonalSecretKind::Generic || id == "password" || id == "passphrase")
}

impl DesktopView {
    pub(super) fn copy_personal_value(
        &mut self,
        value: String,
        field: CopiedField,
        cx: &mut Context<Self>,
    ) {
        static NEXT_COPY: AtomicU64 = AtomicU64::new(0);
        let copy = NEXT_COPY.fetch_add(1, Ordering::Relaxed);
        #[cfg(not(target_family = "wasm"))]
        let marker = format!("factorseal:{}:{copy}", std::process::id());
        #[cfg(not(target_family = "wasm"))]
        cx.write_to_clipboard(gpui::ClipboardItem::new_string_with_metadata(
            value,
            marker.clone(),
        ));
        #[cfg(target_family = "wasm")]
        cx.write_to_clipboard(gpui::ClipboardItem::new_string(value));
        self.personal_copy = Some(PersonalCopy {
            field,
            generation: self.personal_detail.generation(),
            copy,
            at: Instant::now(),
            cleared: false,
        });
        cx.notify();
        #[cfg(not(target_family = "wasm"))]
        cx.spawn(async move |view, cx| {
            loop {
                cx.background_executor().timer(Duration::from_secs(1)).await;
                let counting = view.update(cx, |view, cx| {
                    let counting = view
                        .personal_copy
                        .as_ref()
                        .is_some_and(|copied| copied.copy == copy && !copied.cleared);
                    if counting {
                        cx.notify();
                    }
                    counting
                });
                if !matches!(counting, Ok(true)) {
                    break;
                }
            }
        })
        .detach();
        #[cfg(target_family = "wasm")]
        cx.spawn(async move |view, cx| {
            cx.background_executor().timer(COPY_STATUS_DURATION).await;
            let _ = view.update(cx, |view, cx| view.finish_personal_copy(copy, false, cx));
        })
        .detach();
        #[cfg(not(target_family = "wasm"))]
        // Only clear our own clipboard entry; preserve anything copied afterwards.
        cx.spawn(async move |view, cx| {
            cx.background_executor().timer(CLIPBOARD_CLEAR_DELAY).await;
            let cleared = cx.update(|cx| {
                let ours = cx
                    .read_from_clipboard()
                    .as_ref()
                    .and_then(gpui::ClipboardItem::metadata)
                    == Some(&marker);
                if ours {
                    cx.write_to_clipboard(gpui::ClipboardItem::new_string(String::new()));
                }
                ours
            });
            let _ = view.update(cx, |view, cx| view.finish_personal_copy(copy, cleared, cx));
        })
        .detach();
    }

    fn finish_personal_copy(&mut self, copy: u64, cleared: bool, cx: &mut Context<Self>) {
        let Some(copied) = self
            .personal_copy
            .as_mut()
            .filter(|copied| copied.copy == copy)
        else {
            return;
        };
        cx.notify();
        if !cleared {
            self.personal_copy = None;
            return;
        }
        copied.cleared = true;
        cx.spawn(async move |view, cx| {
            cx.background_executor().timer(COPY_STATUS_DURATION).await;
            let _ = view.update(cx, |view, cx| {
                if view
                    .personal_copy
                    .as_ref()
                    .is_some_and(|copied| copied.copy == copy)
                {
                    view.personal_copy = None;
                    cx.notify();
                }
            });
        })
        .detach();
    }

    fn current_copy(&self) -> Option<(&PersonalCopy, CopyStatus)> {
        self.personal_copy
            .as_ref()
            .filter(|copied| copied.generation == self.personal_detail.generation())
            .map(|copied| (copied, copy_status(copied.at.elapsed(), copied.cleared)))
    }

    pub(super) fn confirmed_copy(&self, field: CopiedField) -> Option<u64> {
        let (copied, status) = self
            .current_copy()
            .filter(|(copied, _)| copied.field == field)?;
        (status == CopyStatus::Copied).then_some(copied.copy)
    }

    pub(super) fn render_copy_status(&self, cx: &App) -> Option<gpui::AnyElement> {
        let (copied, status) = self.current_copy()?;
        let theme = cx.theme();
        let copy = copied.copy;
        let text = h_flex()
            .min_w_0()
            .truncate()
            .items_center()
            .gap_1()
            .text_caption()
            .whitespace_nowrap()
            .text_color(theme.muted_foreground);
        Some(match status {
            CopyStatus::Copied => crate::motion::enter(
                ("copy-status-copied", copy),
                text.text_color(theme.success).child("Copied"),
            )
            .into_any_element(),
            CopyStatus::Clears(seconds) => crate::motion::enter(
                ("copy-status-clears", copy),
                text.child(clipboard_clear_text(seconds)),
            )
            .into_any_element(),
            CopyStatus::Cleared => crate::motion::enter(
                ("copy-status-cleared", copy),
                text.child("Clipboard cleared"),
            )
            .into_any_element(),
        })
    }

    pub(super) fn render_copy_countdown(&self, field: CopiedField, cx: &App) -> Option<Div> {
        let (copied, status) = self
            .current_copy()
            .filter(|(copied, _)| copied.field == field)?;
        if cfg!(target_family = "wasm") || cx.reduce_motion() || status == CopyStatus::Cleared {
            return None;
        }
        let at = copied.at;
        Some(div().absolute().left_0().right_0().bottom(px(-1.)).child(
            div().h(px(2.)).bg(cx.theme().primary).with_animation(
                ("clipboard-clear", copied.copy),
                Animation::new(CLIPBOARD_CLEAR_DELAY).with_max_fps(30.),
                move |fill, _| fill.w(relative(time_left(at.elapsed()))),
            ),
        ))
    }

    pub(super) fn dismiss_change_toast(&mut self, id: u64, cx: &mut Context<Self>) {
        let Some(toast) = self
            .change_toast
            .as_mut()
            .filter(|toast| toast.id == id && !toast.leaving)
        else {
            return;
        };
        if cx.reduce_motion() {
            self.change_toast = None;
            cx.notify();
            return;
        }
        toast.leaving = true;
        cx.notify();
        cx.spawn(async move |view, cx| {
            cx.background_executor()
                .timer(crate::motion::LEAVE_DURATION)
                .await;
            let _ = view.update(cx, |view, cx| {
                if view
                    .change_toast
                    .as_ref()
                    .is_some_and(|toast| toast.id == id)
                {
                    view.change_toast = None;
                    cx.notify();
                }
            });
        })
        .detach();
    }

    fn animate_notice(id: (&'static str, u64), leaving: bool, notice: Div) -> gpui::AnyElement {
        if leaving {
            crate::motion::leave(id, notice).into_any_element()
        } else {
            crate::motion::enter(id, notice).into_any_element()
        }
    }

    pub(super) fn render_notices(&self, cx: &mut Context<Self>) -> Option<Div> {
        let toast = self.render_change_toast(cx)?;
        Some(
            v_flex()
                .absolute()
                .left_0()
                .right_0()
                .bottom(rems(8. / 16.))
                .items_center()
                .child(toast),
        )
    }

    fn notice(cx: &App) -> Div {
        let theme = cx.theme();
        h_flex()
            .relative()
            .items_center()
            .gap_2()
            .pl_3()
            .pr_1()
            .py_1()
            .rounded_md()
            .overflow_hidden()
            .border_1()
            .border_color(theme.border)
            .bg(theme.popover)
            .text_color(theme.popover_foreground)
            .shadow_md()
            .text_caption()
    }

    fn render_change_toast(&self, cx: &mut Context<Self>) -> Option<gpui::AnyElement> {
        let toast = self.change_toast.as_ref()?;
        let theme = cx.theme();
        let undo = toast.undo;
        let id = toast.id;
        Some(Self::animate_notice(
            ("change-toast", id),
            toast.leaving,
            Self::notice(cx)
                .child(if toast.error {
                    Icon::new(IconName::CircleX)
                        .small()
                        .text_color(theme.danger)
                } else {
                    Icon::new(IconName::Check).small().text_color(theme.success)
                })
                .child(toast.message.clone())
                .when_some(undo, |notice, direction| {
                    notice.child(
                        button("personal-change-toast")
                            .ghost()
                            .xsmall()
                            .label(match direction {
                                personal_history::Direction::Undo => "Undo",
                                personal_history::Direction::Redo => "Redo",
                            })
                            .on_click(cx.listener(move |view, _, _, cx| {
                                view.step_personal_history(direction, cx);
                            })),
                    )
                })
                .child(
                    button("dismiss-change-toast")
                        .ghost()
                        .xsmall()
                        .icon(IconName::Close)
                        .tooltip("Dismiss")
                        .on_click(cx.listener(move |view, _, _, cx| {
                            view.dismiss_change_toast(id, cx);
                        })),
                ),
        ))
    }
}

fn copy_status(elapsed: Duration, cleared: bool) -> CopyStatus {
    if cleared {
        CopyStatus::Cleared
    } else if cfg!(target_family = "wasm") || elapsed < COPY_STATUS_DURATION {
        CopyStatus::Copied
    } else {
        CopyStatus::Clears(seconds_left(elapsed))
    }
}

fn seconds_left(elapsed: Duration) -> u64 {
    let left = CLIPBOARD_CLEAR_DELAY.saturating_sub(elapsed);
    (left.as_secs() + u64::from(left.subsec_nanos() > 0)).max(1)
}

fn time_left(elapsed: Duration) -> f32 {
    1. - (elapsed.as_secs_f32() / CLIPBOARD_CLEAR_DELAY.as_secs_f32()).min(1.)
}

fn clipboard_clear_text(seconds: u64) -> String {
    format!("Clears in {seconds} s")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn copied_rows_confirm_then_count_down_to_the_clear() {
        let status = |millis| copy_status(Duration::from_millis(millis), false);
        assert_eq!(status(0), CopyStatus::Copied);
        assert_eq!(status(1_999), CopyStatus::Copied);
        assert_eq!(status(2_000), CopyStatus::Clears(28));
        assert_eq!(status(15_000), CopyStatus::Clears(15));
        assert_eq!(status(29_700), CopyStatus::Clears(1));
        assert_eq!(status(31_000), CopyStatus::Clears(1));
        assert_eq!(
            copy_status(Duration::from_millis(500), true),
            CopyStatus::Cleared
        );
        assert_eq!(clipboard_clear_text(28), "Clears in 28 s");
        assert_eq!(clipboard_clear_text(1), "Clears in 1 s");
    }

    #[test]
    fn countdown_bar_runs_down_with_the_clear() {
        assert!((time_left(Duration::ZERO) - 1.).abs() <= f32::EPSILON);
        assert!((time_left(Duration::from_secs(15)) - 0.5).abs() <= f32::EPSILON);
        assert!(time_left(Duration::from_secs(40)).abs() <= f32::EPSILON);
    }

    #[test]
    fn generation_is_available_for_passwords_but_not_external_credentials() {
        assert!(can_generate_value(
            PersonalSecretKind::Login,
            &PersonalFieldType::Concealed,
            "password"
        ));
        assert!(can_generate_value(
            PersonalSecretKind::SshKey,
            &PersonalFieldType::Concealed,
            "passphrase"
        ));
        assert!(can_generate_value(
            PersonalSecretKind::Generic,
            &PersonalFieldType::Concealed,
            "custom"
        ));
        assert!(!can_generate_value(
            PersonalSecretKind::Login,
            &PersonalFieldType::Text,
            "username"
        ));
        assert!(!can_generate_value(
            PersonalSecretKind::Login,
            &PersonalFieldType::Totp,
            "totp"
        ));
        assert!(!can_generate_value(
            PersonalSecretKind::Card,
            &PersonalFieldType::Concealed,
            "cvv"
        ));
        assert!(!can_generate_value(
            PersonalSecretKind::ApiCredential,
            &PersonalFieldType::Concealed,
            "credential"
        ));
    }
}
