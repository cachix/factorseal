//! Shared presentation for security approval windows.
use super::{App, Bounds, WindowBounds, WindowOptions, px, size};
use gpui::{AppContext as _, Pixels, Size};
use std::rc::Rc;

pub(super) fn options(
    layered: bool,
    title: &str,
    app_id: &str,
    window_size: Size<Pixels>,
    cx: &App,
) -> WindowOptions {
    #[cfg(target_os = "linux")]
    use gpui::layer_shell::{KeyboardInteractivity, Layer, LayerShellOptions};
    let bounds = Bounds::centered(None, window_size, cx);
    WindowOptions {
        window_bounds: Some(WindowBounds::Windowed(bounds)),
        window_min_size: Some(size(px(420.), px(420.))),
        titlebar: (!layered).then(|| gpui::TitlebarOptions {
            title: Some(title.into()),
            ..Default::default()
        }),
        app_id: Some(app_id.to_owned()),
        #[cfg(target_os = "linux")]
        kind: if layered {
            gpui::WindowKind::LayerShell(LayerShellOptions {
                namespace: app_id.to_owned(),
                layer: Layer::Overlay,
                // No anchors: center the requested size without reserving space
                // or changing the layout of the user's tiled windows.
                keyboard_interactivity: KeyboardInteractivity::Exclusive,
                ..Default::default()
            })
        } else {
            gpui::WindowKind::Dialog
        },
        #[cfg(not(any(target_os = "linux", target_family = "wasm")))]
        kind: gpui::WindowKind::Dialog,
        #[cfg(target_family = "wasm")]
        kind: gpui::WindowKind::Normal,
        ..Default::default()
    }
}

// Cancelling the parent task may leave a native window creation already
// queued on the foreground executor. Invalidate its builder immediately.
pub(super) struct Opening {
    _active: Rc<()>,
    _task: gpui::Task<()>,
}

/// Try a layer surface first on Wayland. A platform failure occurs before
/// the root is built, so only one window receives the pending decision.
/// The caller keeps this task until the request is cancelled or displayed.
pub(super) fn open(
    options: impl Fn(bool, &App) -> WindowOptions,
    build: impl Fn(bool, &mut gpui::Window, &mut App) -> gpui::Entity<gpui_component::Root> + 'static,
    failed: impl FnOnce(anyhow::Error, &mut App) + 'static,
    cx: &mut App,
) -> Opening {
    let layered = cfg!(target_os = "linux") && std::env::var_os("WAYLAND_DISPLAY").is_some();
    let layer = layered.then(|| options(true, cx));
    let dialog = options(false, cx);
    let active = Rc::new(());
    let owner = Rc::downgrade(&active);
    let build = Rc::new(move |layered, window: &mut gpui::Window, cx: &mut App| {
        if owner.upgrade().is_none() {
            window.remove_window();
            let empty = cx.new(|_| gpui::Empty);
            return cx.new(|cx| gpui_component::Root::new(empty, window, cx));
        }
        build(layered, window, cx)
    });
    let owner = Rc::downgrade(&active);
    let task = cx.spawn(async move |cx| {
        if let Some(layer) = layer {
            let build = build.clone();
            if cx
                .open_window(layer, move |window, cx| build(true, window, cx))
                .await
                .is_ok()
            {
                return;
            }
        }
        if let Err(error) = cx
            .open_window(dialog, move |window, cx| build(false, window, cx))
            .await
            && owner.upgrade().is_some()
        {
            cx.update(|cx| failed(error, cx));
        }
    });
    Opening {
        _active: active,
        _task: task,
    }
}
