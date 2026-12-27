//! Window activation and compositor-specific fallbacks.
use gpui::{AnyWindowHandle, App};

#[cfg(target_os = "linux")]
use super::{DesktopWindow, niri};

#[cfg(target_os = "macos")]
#[allow(unsafe_code)]
pub(super) fn configure_desktop(window: &gpui::Window) {
    use objc2_app_kit::{NSView, NSWindowCollectionBehavior};
    use raw_window_handle::{HasWindowHandle, RawWindowHandle};

    let Ok(handle) = HasWindowHandle::window_handle(window) else {
        return;
    };
    let RawWindowHandle::AppKit(handle) = handle.as_raw() else {
        return;
    };
    // SAFETY: GPUI lends a valid NSView for this window on the main thread.
    let view = unsafe { &*handle.ns_view.as_ptr().cast::<NSView>() };
    if let Some(window) = view.window() {
        // Bring the window to the current Space when activated.
        window.setCollectionBehavior(
            window.collectionBehavior() | NSWindowCollectionBehavior::MoveToActiveSpace,
        );
    }
}

/// Present an existing desktop window. Call after action dispatch releases it.
pub(super) fn desktop(handle: AnyWindowHandle, cx: &mut App) -> anyhow::Result<()> {
    handle.update(cx, |_, window, cx| {
        #[cfg(not(target_os = "linux"))]
        let _ = cx;
        #[cfg(target_os = "linux")]
        if !window.is_window_active() && std::env::var_os("NIRI_SOCKET").is_some() {
            focus_niri(handle, cx);
            return;
        }
        window.activate_window();
    })
}

#[cfg(target_os = "linux")]
fn focus_niri(handle: AnyWindowHandle, cx: &mut App) {
    cx.spawn(async move |cx| {
        if !crate::platform::unblock(niri::focus_desktop).await {
            cx.update(|cx| {
                let desktop = cx.global::<DesktopWindow>();
                // Ignore a failed request if its window was hidden or replaced.
                if desktop.handle == Some(handle) {
                    let _ = handle.update(cx, |_, window, _| window.activate_window());
                }
            });
        }
    })
    .detach();
}
