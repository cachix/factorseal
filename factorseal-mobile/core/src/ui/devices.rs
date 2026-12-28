//! Pair devices through the vault's sync manager. Approval always names the
//! specific request whose code the user saw, even if a newer one arrives.
use super::*;
use crate::api::{Device, Invitation, Review};
use crate::qr::PAIRING_PREFIX;
use factorseal::personal::totp::unix_now;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Input {
    Name,
    Code,
}

pub(super) fn pairing_title(view: &SyncView) -> Option<&'static str> {
    if let Some(review) = &view.review {
        return Some(if !verified(review) {
            "Pairing failed"
        } else if review.approved_here || review.waiting {
            "Pairing in progress"
        } else {
            "Confirm devices"
        });
    }
    if view.invitation.is_some() {
        return Some("Pairing code");
    }
    view.joining.then_some("Connecting devices")
}

fn last_exchange(now: u64, exchange: Option<u64>) -> String {
    let Some(last) = exchange else {
        return "No exchanges yet".to_owned();
    };
    match now.saturating_sub(last) {
        0..60 => "Synced just now".to_owned(),
        seconds @ 60..3600 => format!("Synced {} min ago", seconds / 60),
        seconds @ 3600..86400 => format!("Synced {} h ago", seconds / 3600),
        seconds => format!("Synced {} d ago", seconds / 86400),
    }
}

fn verified(review: &Review) -> bool {
    review.verified
        && !review.request.trim().is_empty()
        && !review.code.trim().is_empty()
        && review.devices.iter().any(|d| !d.local)
}

fn can_approve(review: &Review) -> bool {
    verified(review) && !review.waiting && !review.approved_here
}

// Snap to physical pixels to keep QR modules sharp. The border is four blank
// modules on each side, including when the phone changes orientation.
#[allow(clippy::cast_precision_loss)]
fn qr(modules: Vec<Vec<bool>>) -> impl IntoElement {
    gpui::canvas(
        |_, _, _| (),
        move |bounds, (), window, _| {
            window.paint_quad(PaintQuad::new(bounds).background(gpui::white()));
            let scale = window.scale_factor();
            let width = f32::from(bounds.size.width) * scale;
            let height = f32::from(bounds.size.height) * scale;
            let side = modules.len() as f32;
            let step = (width.min(height) / (side + 8.)).floor();
            if step < 1. {
                return;
            }
            let origin = point(
                px(
                    (f32::from(bounds.origin.x) * scale + (width - side * step) / 2.).round()
                        / scale,
                ),
                px(
                    (f32::from(bounds.origin.y) * scale + (height - side * step) / 2.).round()
                        / scale,
                ),
            );
            let module_size = size(px(step / scale), px(step / scale));
            for (y, row) in modules.iter().enumerate() {
                for (x, &dark) in row.iter().enumerate() {
                    if dark {
                        let offset =
                            point(px(x as f32 * step / scale), px(y as f32 * step / scale));
                        window.paint_quad(
                            PaintQuad::new(Bounds::new(origin + offset, module_size))
                                .background(gpui::black()),
                        );
                    }
                }
            }
        },
    )
    .w_full()
    .max_w(px(320.))
    .aspect_ratio(1.)
    .flex_shrink_0()
}

impl Mobile {
    pub(super) fn devices(&mut self, cx: &mut Context<Self>) {
        self.clear_page_inputs();
        self.page = Page::Devices(Box::default());
        self.device_action(Request::SyncView, cx);
    }

    pub(super) fn back_to_devices(&mut self) {
        if let Page::Pairing { view, .. } = &mut self.page {
            self.page = Page::Devices(std::mem::take(view));
        }
    }

    fn resume_pairing(&mut self, _: &mut Context<Self>) {
        if let Page::Devices(view) = &mut self.page
            && pairing_title(view).is_some()
        {
            self.page = Page::Pairing {
                view: std::mem::take(view),
                matched: false,
            };
        }
    }

    pub(super) fn tick_devices(&mut self, cx: &mut Context<Self>) {
        if matches!(&self.page, Page::Devices(view) | Page::Pairing { view, .. } if view.running) {
            self.poll(Request::SyncView, cx, |this, response, _| {
                if let Response::Sync(next) = response
                    && matches!(this.page, Page::Devices(_) | Page::Pairing { .. })
                {
                    this.page = next_device_page(&this.page, next, false);
                }
            });
        }
    }

    fn device_action(&mut self, request: Request, cx: &mut Context<Self>) {
        let open = matches!(
            request,
            Request::SyncInvite { .. } | Request::SyncJoin { .. }
        );
        self.request(request, cx, move |this, response, window, cx| {
            if let Response::Sync(next) = response
                && matches!(this.page, Page::Devices(_) | Page::Pairing { .. })
            {
                if open {
                    window.blur(cx);
                    this.finish_dismiss(cx);
                    this.notice = None;
                }
                // Polls can update a pairing or finish it, but must never reopen a page
                // that the user has just left. Back does not cancel a live request.
                this.page = next_device_page(&this.page, next, open);
                cx.notify();
            }
        });
    }

    fn rename_device(&mut self, cx: &mut Context<Self>) {
        let name = self.value("device-name", cx).trim().to_owned();
        if name.is_empty() || name.len() > 80 || activity::visible_text(&name) != name {
            self.message("Use a short name without hidden characters or extra spaces.");
            return;
        }
        self.request(
            Request::SyncStart { name: name.clone() },
            cx,
            move |this, response, window, cx| {
                if let (Page::Devices(view), Response::Sync(next)) = (&mut this.page, response) {
                    **view = next;
                    this.device_name.clone_from(&name);
                    window.blur(cx);
                    this.finish_dismiss(cx);
                    this.notice = None;
                    this.save_settings();
                    cx.notify();
                }
            },
        );
    }

    pub(super) fn join_scan(&mut self, ticket: Zeroizing<String>, cx: &mut Context<Self>) {
        if !matches!(self.page, Page::Devices(_)) {
            return;
        }
        if !ticket.trim().starts_with(PAIRING_PREFIX) {
            self.message("Use a pairing code from FactorSeal.");
            return;
        }
        self.device_action(
            Request::SyncJoin {
                ticket: Secret(ticket),
                name: self.device_name.clone(),
            },
            cx,
        );
    }

    fn device_row(&self, device: &Device) -> Div {
        let access = if device.reader {
            "Personal secrets"
        } else {
            "Storage only"
        };
        let caption = if device.local {
            format!("This device, {access}")
        } else {
            access.to_owned()
        };
        self.device_line(&device.name, device.local, caption)
    }

    fn device_line(&self, name: &str, local: bool, caption: String) -> Div {
        let icon = if local {
            controls::MOBILE
        } else {
            controls::DEVICES
        };
        div()
            .flex()
            .items_center()
            .gap_3()
            .child(self.symbol_tile(icon))
            .child(
                div()
                    .flex_1()
                    .min_w_0()
                    .flex()
                    .flex_col()
                    .child(
                        div()
                            .font_weight(FontWeight::SEMIBOLD)
                            .say(breakable(&activity::visible_text(name))),
                    )
                    .child(div().text_sm().text_color(self.colors.muted).say(caption)),
            )
    }

    fn pairing_review(&self, review: &Review, matched: bool, cx: &mut Context<Self>) -> Div {
        let mut body = div().flex().flex_col().gap_3();
        if !verified(review) {
            return body.child(
                div()
                    .text_color(self.colors.red)
                    .say("Could not verify these devices. Cancel pairing and try again."),
            );
        }
        body = body.children(review.devices.iter().map(|device| self.device_row(device)));
        body = body.child(
            div()
                .my_2()
                .bg(self.colors.panel)
                .rounded_xl()
                .py_5()
                .font_weight(FontWeight::SEMIBOLD)
                .text_3xl()
                .text_center()
                .child(review.code.clone()),
        );
        if can_approve(review) {
            let target = review.request.clone();
            let request = target.clone();
            body.child(self.check_option(
                "codes-match",
                "The codes match on both devices",
                matched,
                move |this, _, _| {
                    if let Page::Pairing { view, matched } = &mut this.page
                        && view
                            .review
                            .as_ref()
                            .is_some_and(|r| r.request == target && can_approve(r))
                    {
                        *matched = !*matched;
                    }
                },
                cx,
            ))
            .child(self.primary_when(
                matched,
                "approve",
                "Pair devices",
                move |this, _, cx| {
                    if let Page::Pairing {
                        view,
                        matched: true,
                    } = &this.page
                        && view
                            .review
                            .as_ref()
                            .is_some_and(|r| r.request == request && can_approve(r))
                    {
                        this.device_action(
                            Request::SyncApprove {
                                request: request.clone(),
                            },
                            cx,
                        );
                    }
                },
                cx,
            ))
        } else {
            body.say("Waiting for the other device to approve.")
        }
    }

    fn pairing_code(&self, invite: &Invitation, cx: &mut Context<Self>) -> Div {
        let left = invite.expires.saturating_sub(unix_now());
        let body = div().flex().flex_col().gap_3();
        if left == 0 {
            return body
                .child(self.symbol_tile(controls::CLOCK))
                .child(
                    div()
                        .text_lg()
                        .font_weight(FontWeight::SEMIBOLD)
                        .say("Pairing code expired"),
                )
                .child(self.primary(
                    "invite",
                    "Create another code",
                    |this, _, cx| this.invite(cx),
                    cx,
                ));
        }
        body.say("Open Devices in FactorSeal on your other device and scan this code.")
            .child(
                div()
                    .id("pairing-code")
                    .role(Role::Image)
                    .aria_label("Pairing QR code")
                    .flex()
                    .justify_center()
                    .child(qr(invite.modules.clone())),
            )
            .child(
                div()
                    .text_sm()
                    .text_center()
                    .text_color(self.colors.muted)
                    .say(format!("Expires in {}:{:02}", left / 60, left % 60)),
            )
            .child(self.button(
                "copy-invite",
                "Copy pairing code",
                |this, _, _| {
                    if let Page::Pairing { view, .. } = &this.page
                        && let Some(invite) = &view.invitation
                        && invite.expires > unix_now()
                    {
                        let ticket = invite.ticket.0.clone();
                        this.copy(&ticket, Some("Pairing code copied"));
                    }
                },
                cx,
            ))
    }

    fn invite(&mut self, cx: &mut Context<Self>) {
        self.device_action(
            Request::SyncInvite {
                name: self.device_name.clone(),
            },
            cx,
        );
    }

    pub(super) fn pairing_screen(
        &self,
        view: &SyncView,
        matched: bool,
        cx: &mut Context<Self>,
    ) -> Div {
        let mut body = div().flex().flex_col().gap_3();
        if let Some(error) = &view.error {
            body = body.child(div().text_color(self.colors.red).child(error.clone()));
        }
        let pairing = if let Some(review) = &view.review {
            Some(self.pairing_review(review, matched, cx))
        } else if let Some(invitation) = &view.invitation {
            Some(self.pairing_code(invitation, cx))
        } else if view.joining {
            Some(
                div()
                    .flex()
                    .items_center()
                    .gap_3()
                    .child(self.symbol_tile(controls::SYNC))
                    .say("Connecting to the other device…"),
            )
        } else {
            None
        };
        if let Some(pairing) = pairing {
            body = body.child(pairing);
            if !view
                .review
                .as_ref()
                .is_some_and(|review| verified(review) && review.approved_here)
            {
                body = body.child(
                    self.button(
                        "cancel-pairing",
                        "Cancel pairing",
                        |this, _, cx| this.device_action(Request::SyncCancel, cx),
                        cx,
                    )
                    .bg(self.colors.bg),
                );
            }
        }
        body
    }

    pub(super) fn device_list(&self, view: &SyncView, cx: &mut Context<Self>) -> Div {
        let mut body = div().flex().flex_col().gap_3();
        if let Some(error) = &view.error {
            body = body.child(div().text_color(self.colors.red).child(error.clone()));
        }
        if view.paired {
            body = body
                .children(
                    view.devices
                        .iter()
                        .filter(|d| d.local)
                        .map(|d| self.device_row(d)),
                )
                .children(
                    view.devices
                        .iter()
                        .filter(|d| !d.local)
                        .map(|d| self.device_row(d)),
                );
            if view.conflicts > 0 {
                body = body.child(
                    div()
                        .text_color(self.colors.red)
                        .say(if view.conflicts == 1 {
                            "1 item has conflicting versions.".to_owned()
                        } else {
                            format!("{} items have conflicting versions.", view.conflicts)
                        }),
                );
            }
            body = body.child(
                div()
                    .flex()
                    .items_center()
                    .gap_2()
                    .pt_1()
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .flex_1()
                            .min_w_0()
                            .child(
                                div()
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .say(last_exchange(unix_now(), view.last_exchange)),
                            )
                            .child(div().text_sm().text_color(self.colors.muted).say(format!(
                                "{} reachable, {} pending",
                                view.reachable, view.pending
                            ))),
                    )
                    .child(self.button(
                        "sync-refresh",
                        "Sync now",
                        |this, _, cx| this.device_action(Request::SyncRefresh, cx),
                        cx,
                    )),
            );
        } else {
            body = body.child(if pairing_title(view).is_none() {
                self.device_identity(cx)
            } else if let Some(local) = view.devices.iter().find(|d| d.local) {
                self.device_row(local)
            } else {
                self.device_line(&self.device_name, true, "This device".to_owned())
            });
        }
        if let Some(title) = pairing_title(view) {
            let icon = if view.invitation.is_some() {
                controls::QR
            } else {
                controls::DEVICES
            };
            let resume = self.setting_row(title, icon, Self::resume_pairing, cx);
            return body
                .child(self.section_title("Current pairing"))
                .child(self.group([resume], cx));
        }
        let scan = self.setting_row("Scan a code", controls::SCAN, |_, _| native::scan(), cx);
        let show = self.setting_row("Show a code", controls::QR, Self::invite, cx);
        let enter = self.setting_row(
            "Enter a code",
            controls::TEXT,
            |this, _| this.open_device_input(Input::Code),
            cx,
        );
        body.child(self.section_title("Pair a device"))
            .child(self.group([scan, show, enter], cx))
    }

    fn device_identity(&self, cx: &mut Context<Self>) -> Div {
        let name = self
            .preference(
                "Device name",
                controls::MOBILE,
                |this, _| this.open_device_input(Input::Name),
                cx,
            )
            .aria_label(format!("Device name, {}", self.device_name))
            .py_3()
            .child(
                div()
                    .flex_1()
                    .min_w_0()
                    .flex()
                    .flex_col()
                    .child(
                        div()
                            .font_weight(FontWeight::SEMIBOLD)
                            .child(breakable(&self.device_name)),
                    )
                    .child(self.caption("This device")),
            )
            .child(
                svg()
                    .data(controls::PENCIL)
                    .size(px(18.))
                    .text_color(self.colors.fg),
            );

        self.group([name], cx)
    }

    fn paste_button(&self, cx: &mut Context<Self>) -> Stateful<Div> {
        self.button("paste-ticket", "Paste", Self::paste_ticket, cx)
            .flex_row_reverse()
            .gap_2()
            .child(
                svg()
                    .data(controls::PASTE)
                    .size(px(19.))
                    .text_color(self.colors.fg),
            )
    }

    fn paste_ticket(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let pasted = Zeroizing::new(native::paste(cx).unwrap_or_default());
        if pasted.trim().starts_with(PAIRING_PREFIX) {
            self.notice = None;
            self.set_value("pairing-ticket", pasted.trim(), window, cx);
        } else {
            self.message("Copy the pairing code on your other device first.");
        }
    }

    fn open_device_input(&mut self, input: Input) {
        self.notice = None;
        self.menu = Some(Menu::Device(input));
    }

    pub(super) fn device_sheet(
        &mut self,
        form: Input,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Stateful<Div> {
        let (key, title, placeholder, initial, action) = match form {
            Input::Name => (
                "device-name",
                "Device name",
                "Device name",
                self.device_name.clone(),
                "Save",
            ),
            Input::Code => (
                "pairing-ticket",
                "Enter pairing code",
                "Pairing code",
                String::new(),
                "Review devices",
            ),
        };
        let focus = !self.inputs.contains_key(key);
        let field = self.input(key, &initial, placeholder, form == Input::Code, window, cx);
        if focus && let Some(input) = self.inputs.get(key) {
            input.update(cx, |input, cx| input.focus(window, cx));
        }
        let sheet = div()
            .id("device-form")
            .occlude()
            .flex()
            .flex_col()
            .max_h(self.available_height(window))
            .overflow_y_scroll()
            .w_full()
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
                    .justify_between()
                    .child(div().text_xl().font_weight(FontWeight::SEMIBOLD).say(title))
                    .child(self.icon_button(
                        "close-device-form",
                        "Close",
                        controls::CLOSE,
                        |this, window, cx| {
                            window.blur(cx);
                            this.dismiss_sheet(cx);
                        },
                        cx,
                    )),
            )
            .child(field)
            .when(form == Input::Code && self.value(key, cx).is_empty(), |s| {
                s.child(self.paste_button(cx))
            })
            .when_some(self.notice.as_ref(), |s, (message, _)| {
                s.child(
                    div()
                        .text_sm()
                        .text_color(self.colors.red)
                        .say(message.clone()),
                )
            })
            .child(
                self.primary_when(
                    self.inputs.get(key).is_some_and(|input| {
                        let value = input.read(cx).value();
                        !value.trim().is_empty()
                            && (form == Input::Code || value.trim() != self.device_name)
                    }),
                    "submit-device-form",
                    action,
                    move |this, window, cx| {
                        window.blur(cx);
                        match form {
                            Input::Name => this.rename_device(cx),
                            Input::Code => this.join_scan(Zeroizing::new(this.value(key, cx)), cx),
                        }
                    },
                    cx,
                )
                .rounded_xl()
                .min_h(px(52.)),
            );
        self.sheet(sheet, cx)
    }
}

fn next_device_page(current: &Page, view: SyncView, open: bool) -> Page {
    if (open || matches!(current, Page::Pairing { .. })) && pairing_title(&view).is_some() {
        // A poll may change the request while the user is reading. Bind the
        // check to the entire displayed review, including device permissions.
        let matched = !open
            && matches!(current, Page::Pairing {view: previous, matched: true}
           if previous.review == view.review && view.review.as_ref().is_some_and(can_approve));
        Page::Pairing {
            view: Box::new(view),
            matched,
        }
    } else {
        Page::Devices(Box::new(view))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn polling_updates_pairing_without_hijacking_device_navigation() {
        let pending = || SyncView {
            joining: true,
            ..SyncView::default()
        };
        let list = Page::Devices(Box::default());
        let pairing = next_device_page(&list, pending(), true);
        assert!(matches!(pairing, Page::Pairing { .. }));
        assert!(matches!(
            next_device_page(&pairing, pending(), false),
            Page::Pairing { .. }
        ));
        assert!(matches!(
            next_device_page(&list, pending(), false),
            Page::Devices(_)
        ));
        for open in [true, false] {
            assert!(matches!(
                next_device_page(&pairing, SyncView::default(), open),
                Page::Devices(_)
            ));
        }
    }

    #[test]
    fn approval_requires_verified_devices_a_code_and_local_consent() {
        let mut review = Review {
            request: "id".into(),
            code: "123 456".into(),
            devices: vec![Device {
                name: "Phone".into(),
                local: false,
                reader: true,
            }],
            verified: false,
            waiting: false,
            approved_here: false,
        };
        assert!(!can_approve(&review));
        review.verified = true;
        assert!(can_approve(&review));
        review.waiting = true;
        assert!(!can_approve(&review));
        review.waiting = false;
        review.approved_here = true;
        assert!(!can_approve(&review));
        review.approved_here = false;
        review.code.clear();
        assert!(!can_approve(&review));
    }

    #[test]
    fn a_check_is_only_valid_for_the_same_review_on_the_same_screen() {
        let pending = || SyncView {
            review: Some(Review {
                request: "first".into(),
                devices: vec![Device {
                    name: "Computer".into(),
                    local: false,
                    reader: true,
                }],
                code: "123 456".into(),
                verified: true,
                approved_here: false,
                waiting: false,
            }),
            ..SyncView::default()
        };
        let checked = Page::Pairing {
            view: Box::new(pending()),
            matched: true,
        };
        let matches = |next| matches!(next, Page::Pairing { matched: true, .. });
        assert!(matches(next_device_page(&checked, pending(), false)));
        assert!(!matches(next_device_page(&checked, pending(), true)));
        let list = Page::Devices(Box::new(pending()));
        assert!(!matches(next_device_page(&list, pending(), true)));
        for change in [
            |r: &mut Review| r.request = "second".into(),
            |r: &mut Review| r.code = "789 123".into(),
            |r: &mut Review| r.devices[0].reader = false,
            |r: &mut Review| r.devices[0].name = "Another computer".into(),
            |r: &mut Review| r.verified = false,
            |r: &mut Review| r.waiting = true,
        ] {
            let mut next = pending();
            change(next.review.as_mut().unwrap());
            assert!(!matches(next_device_page(&checked, next, false)));
        }
    }

    #[test]
    fn sync_age_handles_clock_skew() {
        assert_eq!(last_exchange(5, Some(6)), "Synced just now");
        assert_eq!(last_exchange(60, Some(0)), "Synced 1 min ago");
        assert_eq!(last_exchange(4000, None), "No exchanges yet");
    }
}
