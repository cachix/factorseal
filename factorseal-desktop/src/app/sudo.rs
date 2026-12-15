//! One local approval prompt for each sudo PAM transaction.

use std::io::Read as _;
use std::os::unix::net::{UnixListener, UnixStream};
use std::sync::Arc;
use std::time::Duration;

use factorseal::sudo::{self, Request};
use gpui::{
    AnyWindowHandle, App, AsyncApp, Context, Global, Render, Task, Window, div, prelude::*, px,
};
use gpui_component::{
    ActiveTheme as _, Root, StyledExt as _, button::ButtonVariants as _, h_flex, v_flex,
};
use smol::{Async, Timer, channel, future};

use super::{DesktopRuntime, RuntimeGlobal, Snapshot};
use crate::controls::button;

#[derive(Default)]
struct SudoApproval {
    listener: Option<([u8; 32], Task<()>)>,
    prompt: Option<(AnyWindowHandle, channel::Sender<bool>)>,
}
impl Global for SudoApproval {}

pub(super) fn setup(snapshot: &Snapshot, cx: &mut App) {
    cx.set_global(SudoApproval::default());
    update(snapshot, cx);
}

pub(crate) fn listening(fingerprint: &[u8; 32], cx: &App) -> bool {
    cx.global::<SudoApproval>()
        .listener
        .as_ref()
        .is_some_and(|(active, _)| active == fingerprint)
}

pub(super) fn update(snapshot: &Snapshot, cx: &mut App) {
    let Snapshot::Unsealed {
        metadata,
        owned: true,
        ..
    } = snapshot
    else {
        cx.global_mut::<SudoApproval>().listener = None;
        close(cx);
        return;
    };
    let key = metadata.public_signing_key();
    let fingerprint = sudo::key_fingerprint(key);
    if listening(&fingerprint, cx) {
        return;
    }
    cx.global_mut::<SudoApproval>().listener = None;
    close(cx);
    let listener = match sudo::listen(key).and_then(Async::new) {
        Ok(listener) => listener,
        Err(error) => {
            eprintln!("FactorSeal: could not start sudo approvals: {error}");
            return;
        }
    };
    let runtime = Arc::clone(&cx.global::<RuntimeGlobal>().0);
    let task = cx.spawn(async move |cx| {
        serve(listener, runtime, cx).await;
        cx.update(|cx| {
            if listening(&fingerprint, cx) {
                cx.global_mut::<SudoApproval>().listener = None;
                close(cx);
                cx.refresh_windows();
            }
        });
    });
    cx.global_mut::<SudoApproval>().listener = Some((fingerprint, task));
}

async fn serve(listener: Async<UnixListener>, runtime: Arc<DesktopRuntime>, cx: &mut AsyncApp) {
    loop {
        let (socket, _) = match listener.accept().await {
            Ok(connection) => connection,
            Err(error) => {
                eprintln!("FactorSeal: sudo approvals stopped: {error}");
                return;
            }
        };
        let Ok(socket) = socket.into_inner() else {
            continue;
        };
        let Ok((socket, request)) = smol::unblock(move || read_request(socket)).await else {
            continue;
        };
        let Ok(socket) = Async::new(socket) else {
            continue;
        };
        let Some(decision) = cx.update(|cx| show(&request, cx)) else {
            continue;
        };
        let approved = future::race(async { decision.recv().await.unwrap_or(false) }, async {
            future::race(
                async {
                    Timer::after(sudo::APPROVAL_TIMEOUT.saturating_sub(Duration::from_secs(2)))
                        .await;
                },
                async {
                    let _ = socket.read_with(|mut socket| socket.read(&mut [0])).await;
                },
            )
            .await;
            false
        })
        .await;
        cx.update(close);
        if approved {
            let runtime = Arc::clone(&runtime);
            if let Ok(signature) = smol::unblock(move || runtime.sign_sudo_approval(request)).await
                && let Ok(socket) = socket.into_inner()
            {
                let _ = smol::unblock(move || {
                    socket.set_nonblocking(false)?;
                    sudo::send_signature(socket, &signature)
                })
                .await;
            }
        }
    }
}

fn read_request(socket: UnixStream) -> std::io::Result<(UnixStream, Request)> {
    socket.set_nonblocking(false)?;
    let request = sudo::read_pam_request(&socket)?;
    Ok((socket, request))
}

fn show(request: &Request, cx: &mut App) -> Option<channel::Receiver<bool>> {
    let (respond, receive) = channel::bounded(1);
    let layered = std::env::var_os("WAYLAND_DISPLAY").is_some();
    let options = |layered, cx: &App| {
        super::approval_window::options(
            layered,
            "Approve sudo",
            "dev.factorseal.SudoApproval",
            gpui::size(px(500.), px(430.)),
            cx,
        )
    };
    let open = |window: &mut Window, cx: &mut App| {
        window.on_window_should_close(cx, |_, cx| {
            cx.global_mut::<SudoApproval>().prompt.take();
            true
        });
        let prompt = cx.new(|_| Prompt {
            invocation: request.invocation.clone(),
        });
        cx.new(|cx| Root::new(prompt, window, cx))
    };
    let handle = cx
        .open_window(options(layered, cx), open)
        .or_else(|error| {
            if layered {
                cx.open_window(options(false, cx), open)
            } else {
                Err(error)
            }
        })
        .ok()?;
    cx.global_mut::<SudoApproval>().prompt = Some((handle.into(), respond));
    Some(receive)
}

fn close(cx: &mut App) {
    if let Some((handle, _)) = cx.global_mut::<SudoApproval>().prompt.take() {
        let _ = handle.update(cx, |_, window, _| window.remove_window());
    }
}

fn decide(approved: bool, cx: &mut App) {
    if let Some((_, respond)) = cx.global::<SudoApproval>().prompt.as_ref() {
        let _ = respond.try_send(approved);
        respond.close();
    }
}

struct Prompt {
    invocation: String,
}

impl Render for Prompt {
    fn render(&mut self, _: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        v_flex()
            .size_full()
            .bg(cx.theme().background)
            .text_color(cx.theme().foreground)
            .p_6()
            .gap_4()
            .child(div().text_xl().font_semibold().child("Approve sudo"))
            .child(
                div()
                    .id("sudo-invocation")
                    .flex_1()
                    .min_h_0()
                    .overflow_scroll()
                    .rounded_md()
                    .bg(cx.theme().muted)
                    .p_3()
                    .child(self.invocation.clone()),
            )
            .child(
                h_flex()
                    .justify_end()
                    .gap_3()
                    .child(
                        button("deny-sudo")
                            .label("Deny")
                            .on_click(|_, _, cx| decide(false, cx)),
                    )
                    .child(
                        button("approve-sudo")
                            .label("Approve")
                            .primary()
                            .on_click(|_, _, cx| decide(true, cx)),
                    ),
            )
    }
}
