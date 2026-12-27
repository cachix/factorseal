//! One local approval prompt for each sudo PAM transaction.

use std::io::Read as _;
use std::os::unix::net::{UnixListener, UnixStream};
use std::sync::Arc;
use std::time::{Duration, Instant};

use factorseal::sudo::{self, Request};
use gpui::{
    AnyWindowHandle, App, AsyncApp, Context, Global, Render, Task, Window, div, prelude::*, px,
};
use gpui_component::{
    ActiveTheme as _, Root, StyledExt as _, button::ButtonVariants as _, h_flex, v_flex,
};
use smol::{Async, Timer, channel, future};

use super::{DesktopRuntime, DesktopWindow, RuntimeGlobal, Snapshot};
use crate::controls::button;

#[derive(Default)]
struct SudoApproval {
    listener: Option<([u8; 32], Task<()>)>,
    // Unlocking can only resume the review. Only the prompt can approve.
    unlock: Option<channel::Sender<()>>,
    prompt: Option<(AnyWindowHandle, channel::Sender<bool>)>,
    opening: Option<super::approval_window::Opening>,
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

pub(crate) fn revoked(fingerprint: &[u8; 32], cx: &mut App) {
    if listening(fingerprint, cx) {
        close(cx);
    }
}

pub(super) fn update(snapshot: &Snapshot, cx: &mut App) {
    // The public key is available while sealed. Keep the same listener and
    // PAM connection alive across the transition to the owned, live vault.
    let (Snapshot::Sealed { metadata, .. }
    | Snapshot::Unlocking { metadata, .. }
    | Snapshot::Unsealed {
        metadata,
        owned: true,
        ..
    }) = snapshot
    else {
        cx.global_mut::<SudoApproval>().listener = None;
        close(cx);
        return;
    };
    let key = metadata.public_signing_key();
    let fingerprint = sudo::key_fingerprint(key);
    if listening(&fingerprint, cx) {
        match snapshot {
            Snapshot::Unsealed { .. } => {
                if let Some(resume) = cx.global_mut::<SudoApproval>().unlock.take() {
                    let _ = resume.try_send(());
                }
            }
            Snapshot::Sealed { error: Some(_), .. } => close(cx),
            // A refresh while sealed must not dismiss a pending unlock.
            Snapshot::Sealed { .. } | Snapshot::Unlocking { .. } => close_review(cx),
            _ => {}
        }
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
        if let Err(error) = serve(listener, runtime, cx).await {
            eprintln!("FactorSeal: sudo approvals stopped: {error}");
        }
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

async fn serve(
    listener: Async<UnixListener>,
    runtime: Arc<DesktopRuntime>,
    cx: &mut AsyncApp,
) -> std::io::Result<()> {
    loop {
        let (socket, _) = listener.accept().await?;
        // Parsing, unlocking and review share the original PAM deadline.
        let deadline =
            Instant::now() + sudo::APPROVAL_TIMEOUT.saturating_sub(Duration::from_secs(2));
        let Ok((socket, request)) = smol::unblock(move || read_request(socket.into_inner()?)).await
        else {
            continue;
        };
        let Ok(socket) = Async::new(socket) else {
            continue;
        };
        if Instant::now() >= deadline {
            continue;
        }
        let active = async {
            let unlock = cx.update(request_unlock);
            let approved = approved_before(&socket, deadline, unlock, || {
                cx.update(|cx| show(&request, cx))
            })
            .await;
            let still_open = cx.update(|cx| {
                let open = cx.global::<SudoApproval>().prompt.is_some();
                close(cx);
                open
            });
            if !approved || !still_open {
                return;
            }
            let runtime = Arc::clone(&runtime);
            if let Ok(signature) = smol::unblock(move || runtime.sign_sudo_approval(request)).await
                && Instant::now() < deadline
                && let Ok(socket) = socket.into_inner()
            {
                let _ = smol::unblock(move || {
                    socket.set_nonblocking(false)?;
                    sudo::send_signature(socket, &signature)
                })
                .await;
            }
        };
        while_busy(&listener, active, |socket| {
            let (socket, _) = read_request(socket)?;
            sudo::send_busy(socket)
        })
        .await?;
    }
}

async fn approved_before(
    socket: &Async<UnixStream>,
    deadline: Instant,
    unlock: Option<channel::Receiver<()>>,
    review: impl FnOnce() -> Option<channel::Receiver<bool>>,
) -> bool {
    let disconnected = async {
        let _ = socket.read_with(|mut socket| socket.read(&mut [0])).await;
        false
    };
    let expired = async {
        Timer::at(deadline).await;
        false
    };
    let response = async {
        if let Some(unlock) = unlock
            && unlock.recv().await.is_err()
        {
            return false;
        }
        if Instant::now() >= deadline {
            return false;
        }
        let Some(decision) = review() else {
            return false;
        };
        decision.recv().await.unwrap_or(false)
    };
    future::or(expired, future::or(disconnected, response)).await && Instant::now() < deadline
}

// Never queue another prompt behind a user's decision. Its PAM transaction
// has an independent deadline and may already be expiring by the time we show it.
async fn while_busy(
    listener: &Async<UnixListener>,
    active: impl Future<Output = ()>,
    reject: fn(UnixStream) -> std::io::Result<()>,
) -> std::io::Result<()> {
    future::or(
        async {
            active.await;
            Ok(())
        },
        async {
            loop {
                let (socket, _) = listener.accept().await?;
                let _ = smol::unblock(move || reject(socket.into_inner()?)).await;
            }
        },
    )
    .await
}

fn read_request(socket: UnixStream) -> std::io::Result<(UnixStream, Request)> {
    socket.set_nonblocking(false)?;
    let request = sudo::read_pam_request(&socket)?;
    Ok((socket, request))
}

fn request_unlock(cx: &mut App) -> Option<channel::Receiver<()>> {
    if !matches!(
        cx.global::<DesktopWindow>().snapshot,
        Snapshot::Sealed { .. } | Snapshot::Unlocking { .. }
    ) {
        return None;
    }
    let (resume, wait) = channel::bounded(1);
    cx.global_mut::<SudoApproval>().unlock = Some(resume.clone());
    super::present_desktop(cx, move |view, cx| {
        if !cx
            .global::<SudoApproval>()
            .unlock
            .as_ref()
            .is_some_and(|active| active.same_channel(&resume))
        {
            return;
        }
        if let Some(view) = view {
            view.update(cx, |view, cx| {
                view.settings_open = false;
                view.focus_password = true;
                cx.notify();
            });
        } else {
            cancel_unlock(cx);
        }
    });
    Some(wait)
}

pub(super) fn unlock_form(
    title: &'static str,
    form: gpui::Div,
    cx: &App,
) -> (&'static str, gpui::Div) {
    if cx
        .try_global::<SudoApproval>()
        .is_none_or(|sudo| sudo.unlock.is_none())
    {
        return (title, form);
    }
    (
        "Unseal to review a sudo request",
        form.child(
            button("cancel-sudo-unlock")
                .label("Cancel sudo request")
                .w_full()
                .on_click(|_, _, cx| cancel_unlock(cx)),
        ),
    )
}

pub(super) fn cancel_unlock(cx: &mut App) {
    if cx.global_mut::<SudoApproval>().unlock.take().is_some() {
        cx.refresh_windows();
    }
}

fn show(request: &Request, cx: &mut App) -> Option<channel::Receiver<bool>> {
    if !matches!(
        cx.global::<DesktopWindow>().snapshot,
        Snapshot::Unsealed { owned: true, .. }
    ) {
        return None;
    }
    let (respond, receive) = channel::bounded(1);
    let invocation = request.invocation.clone();
    let options = |layered, cx: &App| {
        super::approval_window::options(
            layered,
            "Approve sudo",
            "dev.factorseal.SudoApproval",
            gpui::size(px(500.), px(430.)),
            cx,
        )
    };
    let open = move |_, window: &mut Window, cx: &mut App| {
        window.on_window_should_close(cx, |_, cx| {
            cx.global_mut::<SudoApproval>().prompt.take();
            true
        });
        let state = cx.global_mut::<SudoApproval>();
        state.opening = None;
        state.prompt = Some((window.window_handle(), respond.clone()));
        let prompt = cx.new(|_| Prompt {
            invocation: invocation.clone(),
        });
        cx.new(|cx| Root::new(prompt, window, cx))
    };
    cx.global_mut::<SudoApproval>().opening = Some(super::approval_window::open(
        options,
        open,
        |_, cx| close_review(cx),
        cx,
    ));
    Some(receive)
}

fn close(cx: &mut App) {
    cancel_unlock(cx);
    close_review(cx);
}

fn close_review(cx: &mut App) {
    cx.global_mut::<SudoApproval>().opening = None;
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unlocking_only_opens_review_and_requires_a_separate_decision() {
        for approve in [true, false] {
            let (client, _peer) = UnixStream::pair().unwrap();
            let socket = Async::new(client).unwrap();
            let (resume, unlock) = channel::bounded(1);
            let (respond, decision) = channel::bounded(1);
            let shown = std::cell::Cell::new(false);
            let mut pending = std::pin::pin!(approved_before(
                &socket,
                Instant::now() + sudo::APPROVAL_TIMEOUT,
                Some(unlock),
                || {
                    shown.set(true);
                    Some(decision)
                }
            ));

            assert_eq!(smol::block_on(future::poll_once(&mut pending)), None);
            assert!(!shown.get());
            resume.try_send(()).unwrap();
            assert_eq!(smol::block_on(future::poll_once(&mut pending)), None);
            assert!(shown.get());
            respond.try_send(approve).unwrap();
            assert_eq!(smol::block_on(pending), approve);
        }
    }

    #[test]
    fn cancelling_unlock_cannot_resume_a_later_request() {
        let (client, _peer) = UnixStream::pair().unwrap();
        let socket = Async::new(client).unwrap();
        let (resume, unlock) = channel::bounded(1);
        drop(resume);
        assert!(!smol::block_on(approved_before(
            &socket,
            Instant::now() + sudo::APPROVAL_TIMEOUT,
            Some(unlock),
            || panic!("a cancelled unlock must not open review"),
        )));
    }

    #[test]
    fn disconnect_while_locked_discards_the_pending_request() {
        let (client, peer) = UnixStream::pair().unwrap();
        let socket = Async::new(client).unwrap();
        let (resume, unlock) = channel::bounded(1);
        let mut pending = std::pin::pin!(approved_before(
            &socket,
            Instant::now() + sudo::APPROVAL_TIMEOUT,
            Some(unlock),
            || panic!("a disconnected terminal must not open review"),
        ));
        assert_eq!(smol::block_on(future::poll_once(&mut pending)), None);
        drop(peer);
        assert!(!smol::block_on(pending));
        assert!(resume.is_closed());
    }

    #[test]
    fn unlock_cannot_restart_an_expired_approval_budget() {
        let (client, _peer) = UnixStream::pair().unwrap();
        let socket = Async::new(client).unwrap();
        let (resume, unlock) = channel::bounded(1);
        resume.try_send(()).unwrap();
        assert!(!smol::block_on(approved_before(
            &socket,
            Instant::now(),
            Some(unlock),
            || panic!("an expired request must not open review"),
        )));
    }

    #[test]
    fn sealing_during_review_cancels_the_decision() {
        let (client, _peer) = UnixStream::pair().unwrap();
        let socket = Async::new(client).unwrap();
        let (respond, decision) = channel::bounded(1);
        let mut pending = std::pin::pin!(approved_before(
            &socket,
            Instant::now() + sudo::APPROVAL_TIMEOUT,
            None,
            || Some(decision),
        ));
        assert_eq!(smol::block_on(future::poll_once(&mut pending)), None);
        drop(respond);
        assert!(!smol::block_on(pending));
    }

    #[test]
    fn expired_prompt_cannot_accept_a_queued_click() {
        let (client, _peer) = UnixStream::pair().unwrap();
        let socket = Async::new(client).unwrap();
        let (respond, receive) = channel::bounded(1);
        respond.try_send(true).unwrap();
        assert!(!smol::block_on(approved_before(
            &socket,
            Instant::now(),
            None,
            || Some(receive)
        )));
    }

    #[test]
    fn overlapping_request_gets_a_reply_while_the_first_prompt_is_open() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("sudo");
        let listener = Async::new(UnixListener::bind(&path).unwrap()).unwrap();
        let client = UnixStream::connect(path).unwrap();
        client
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        let active = smol::unblock(move || {
            let mut client = client;
            let mut reply = Vec::new();
            client.read_to_end(&mut reply).unwrap();
            assert_eq!(reply, b"factorseal/sudo-busy/v1");
        });
        smol::block_on(while_busy(&listener, active, sudo::send_busy)).unwrap();
    }
}
