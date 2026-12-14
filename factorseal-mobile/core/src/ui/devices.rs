//! Pair devices through the vault's sync manager. Approval always names the
//! specific request whose code the user saw, even if a newer one arrives.
use super::*;
use crate::api::{Device, Invitation, Review};
use factorseal::personal::totp::unix_now;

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

fn can_approve(review: &Review) -> bool {
    review.verified
        && !review.waiting
        && !review.approved_here
        && !review.code.is_empty()
        && !review.devices.is_empty()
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
        self.leave_tab();
        self.pairing_input = false;
        self.page = Page::Devices(Box::default());
        self.device_action(Request::SyncView, cx);
    }

    pub(super) fn tick_devices(&mut self, cx: &mut Context<Self>) {
        if matches!(&self.page, Page::Devices(view) if view.running) {
            self.device_action(Request::SyncView, cx);
        }
    }

    fn device_action(&mut self, request: Request, cx: &mut Context<Self>) {
        self.request(request, cx, |this, response, _, cx| {
            if let (Page::Devices(view), Response::Sync(next)) = (&mut this.page, response) {
                **view = next;
                cx.notify();
            }
        });
    }

    fn rename_device(&mut self, cx: &mut Context<Self>) {
        let name = self.value("device-name", cx).trim().to_owned();
        if name.is_empty() || name.len() > 80 || name.chars().any(char::is_control) {
            self.message("Use a short device name without control characters.");
            return;
        }
        self.request(
            Request::SyncStart { name: name.clone() },
            cx,
            move |this, response, _, cx| {
                if let (Page::Devices(view), Response::Sync(next)) = (&mut this.page, response) {
                    **view = next;
                    this.device_name.clone_from(&name);
                    this.message("Device name saved.");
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
        if !ticket.trim().starts_with("factorseal-sync:") {
            self.message("Use a pairing code from FactorSeal.");
            return;
        }
        self.pairing_input = false;
        self.clear_inputs();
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
        let icon = if device.local {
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
                            .truncate()
                            .child(device.name.clone()),
                    )
                    .child(div().text_sm().text_color(self.colors.muted).child(caption)),
            )
    }

    fn pairing_review(&self, review: &Review, cx: &mut Context<Self>) -> Div {
        let mut body = div()
            .flex()
            .flex_col()
            .gap_3()
            .child(
                div()
                    .text_xl()
                    .font_weight(FontWeight::SEMIBOLD)
                    .child("Confirm devices"),
            )
            .child(
                div()
                    .text_color(self.colors.muted)
                    .child("Check each device and compare the codes on both screens."),
            )
            .children(review.devices.iter().map(|device| self.device_row(device)));
        if !review.verified || review.code.is_empty() || review.devices.is_empty() {
            return body.child(
                div()
                    .text_color(self.colors.red)
                    .child("Could not verify the devices. Cancel and try again."),
            );
        }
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
            let request = review.request.clone();
            body.child(self.primary(
                "approve",
                "The codes match",
                move |this, _, cx| {
                    if let Page::Devices(view) = &this.page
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
            body.child("Waiting for the other device to approve.")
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
                        .child("Pairing code expired"),
                )
                .child(self.primary(
                    "invite",
                    "Create another code",
                    |this, _, cx| this.invite(cx),
                    cx,
                ));
        }
        body.child("Open Devices in FactorSeal on your other device and scan this code.")
            .child(
                div()
                    .flex()
                    .justify_center()
                    .child(qr(invite.modules.clone())),
            )
            .child(
                div()
                    .text_sm()
                    .text_center()
                    .text_color(self.colors.muted)
                    .child(format!("Expires in {}:{:02}", left / 60, left % 60)),
            )
            .child(self.button(
                "copy-invite",
                "Copy pairing code",
                |this, _, _| {
                    if let Page::Devices(view) = &this.page
                        && let Some(invite) = &view.invitation
                        && invite.expires > unix_now()
                    {
                        let ticket = invite.ticket.0.clone();
                        this.copy(&ticket);
                    }
                },
                cx,
            ))
    }

    fn invite(&mut self, cx: &mut Context<Self>) {
        self.clear_inputs();
        self.device_action(
            Request::SyncInvite {
                name: self.device_name.clone(),
            },
            cx,
        );
    }

    pub(super) fn devices_screen(&mut self, window: &mut Window, cx: &mut Context<Self>) -> Div {
        let Page::Devices(view) = &self.page else {
            return div();
        };
        let mut body = div().flex().flex_col().gap_3();
        if let Some(error) = &view.error {
            body = body.child(div().text_color(self.colors.red).child(error.clone()));
        }
        let pairing = if let Some(review) = &view.review {
            Some(self.pairing_review(review, cx))
        } else if let Some(invitation) = &view.invitation {
            Some(self.pairing_code(invitation, cx))
        } else if view.joining {
            Some(
                div()
                    .flex()
                    .items_center()
                    .gap_3()
                    .child(self.symbol_tile(controls::SYNC))
                    .child("Connecting to the other device…"),
            )
        } else {
            None
        };
        if let Some(pairing) = pairing {
            body = body.child(pairing);
            if !view
                .review
                .as_ref()
                .is_some_and(|review| review.approved_here)
            {
                body = body.child(self.button(
                    "cancel-pairing",
                    "Cancel pairing",
                    |this, _, cx| this.device_action(Request::SyncCancel, cx),
                    cx,
                ));
            }
            return body;
        }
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
                    .child(format!("{} sync conflicts", view.conflicts)),
            );
        }
        if view.paired {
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
                                    .child(last_exchange(unix_now(), view.last_exchange)),
                            )
                            .child(div().text_sm().text_color(self.colors.muted).child(format!(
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
            body = body.child(self.device_name_editor(window, cx));
        }
        body.child(self.pairing_actions(window, cx))
    }

    fn device_name_editor(&mut self, window: &mut Window, cx: &mut Context<Self>) -> Div {
        let name = self.device_name.clone();
        div()
            .flex()
            .flex_col()
            .gap_2()
            .child(
                div()
                    .text_sm()
                    .text_color(self.colors.muted)
                    .font_weight(FontWeight::SEMIBOLD)
                    .child("This device"),
            )
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap_2()
                    .child(div().min_w_0().flex_1().child(self.input(
                        "device-name",
                        &name,
                        "Device name",
                        false,
                        window,
                        cx,
                    )))
                    .child(
                        self.button(
                            "rename-device",
                            "Save",
                            |this, window, cx| {
                                window.blur(cx);
                                this.rename_device(cx);
                            },
                            cx,
                        )
                        .rounded_xl()
                        .min_h(px(52.)),
                    ),
            )
    }

    fn pairing_actions(&mut self, window: &mut Window, cx: &mut Context<Self>) -> Div {
        let scan = self.setting_row("Scan a code", controls::SCAN, |_, _| native::scan(), cx);
        let show = self.setting_row("Show a code", controls::QR, Self::invite, cx);
        let section = div()
            .flex()
            .flex_col()
            .gap_3()
            .child(self.section_title("Pair a device"));
        if !self.pairing_input {
            let enter = self.setting_row(
                "Enter a code",
                controls::TEXT,
                |this, _| this.pairing_input = true,
                cx,
            );
            return section.child(self.group([scan, show, enter], cx));
        }
        let focus = !self.inputs.contains_key("pairing-ticket");
        let input = self.input("pairing-ticket", "", "Pairing code", true, window, cx);
        if focus && let Some(ticket) = self.inputs.get("pairing-ticket") {
            ticket.update(cx, |ticket, cx| ticket.focus(window, cx));
        }
        section.child(self.group([scan, show], cx)).child(
            div()
                .flex()
                .items_center()
                .gap_2()
                .child(self.icon_button(
                    "cancel-entry",
                    "Close code entry",
                    controls::CLOSE,
                    |this, window, cx| {
                        window.blur(cx);
                        this.pairing_input = false;
                        this.inputs.remove("pairing-ticket");
                    },
                    cx,
                ))
                .child(div().min_w_0().flex_1().child(input))
                .child(
                    self.button(
                        "join",
                        "Pair",
                        |this, window, cx| {
                            let value = Zeroizing::new(this.value("pairing-ticket", cx));
                            window.blur(cx);
                            this.join_scan(value, cx);
                        },
                        cx,
                    )
                    .rounded_xl()
                    .min_h(px(52.)),
                ),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::{Device, Review, can_approve, last_exchange};

    #[test]
    fn approval_requires_verified_devices_a_code_and_local_consent() {
        let mut review = Review {
            request: "id".into(),
            code: "123 456".into(),
            devices: vec![Device {
                name: "Phone".into(),
                local: true,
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
    fn sync_age_handles_clock_skew() {
        assert_eq!(last_exchange(5, Some(6)), "Synced just now");
        assert_eq!(last_exchange(60, Some(0)), "Synced 1 min ago");
        assert_eq!(last_exchange(4000, None), "No exchanges yet");
    }
}
