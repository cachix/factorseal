#![allow(unsafe_code)]

use crate::api::{Platform, Scan};
use crate::{qr, ui};
use factorseal::transfer::MAX_TRANSFER_FILE_BYTES;
use std::ffi::{CStr, c_char};
use std::sync::OnceLock;

// Swift owns the UIKit callbacks in iosApp/GPUI/Bridge.h for the entire process.
#[repr(C)]
pub struct Host {
    copy: extern "C" fn(*const u8, usize, u64) -> bool,
    clear_clipboard: extern "C" fn(),
    open_website: extern "C" fn(*const u8, usize) -> bool,
    scan: extern "C" fn(),
    pick_file: extern "C" fn(),
    save_file: extern "C" fn(*const u8, usize, *const u8, usize) -> bool,
    cancel_requests: extern "C" fn(),
    biometric_available: extern "C" fn() -> bool,
    hold_feedback: extern "C" fn(),
}

static HOST: OnceLock<Host> = OnceLock::new();
static DEVICE_NAME: OnceLock<String> = OnceLock::new();

#[unsafe(no_mangle)]
pub unsafe extern "C" fn factorseal_gpui_run(
    directory: *const c_char,
    device_name: *const c_char,
    host: Host,
) {
    // Swift's withCString supplies non-null UTF-8 text until this call returns.
    if let Ok(name) = unsafe { CStr::from_ptr(device_name) }.to_str() {
        let _ = DEVICE_NAME.set(name.to_owned());
    }
    let Ok(directory) = unsafe { CStr::from_ptr(directory) }.to_str() else {
        return;
    };
    let directory = directory.to_owned();
    if HOST.set(host).is_ok() {
        gpui::Application::with_platform(gpui_ios::current_platform(false))
            .run(move |cx| ui::launch(cx, directory, Platform::Ios, None));
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn factorseal_gpui_foreground() {
    ui::foreground();
}

#[unsafe(no_mangle)]
pub extern "C" fn factorseal_gpui_lock() {
    ui::lock();
}

#[unsafe(no_mangle)]
pub extern "C" fn factorseal_gpui_background() {
    ui::background();
}

#[unsafe(no_mangle)]
pub extern "C" fn factorseal_gpui_locked_frame_ready() -> bool {
    ui::locked_frame_ready()
}

pub(crate) fn copy(text: &str, seconds: u64) -> bool {
    HOST.get()
        .is_some_and(|host| (host.copy)(text.as_ptr(), text.len(), seconds))
}

pub(crate) fn clear_clipboard() {
    if let Some(host) = HOST.get() {
        (host.clear_clipboard)();
    }
}

pub(crate) fn cancel_requests() {
    if let Some(host) = HOST.get() {
        (host.cancel_requests)();
    }
}

pub(crate) fn hold_feedback() {
    if let Some(host) = HOST.get() {
        (host.hold_feedback)();
    }
}

pub(crate) fn biometric_available() -> bool {
    HOST.get().is_some_and(|host| (host.biometric_available)())
}

pub(crate) fn paste(cx: &gpui::App) -> Option<String> {
    cx.read_from_clipboard()?.text()
}

pub(crate) fn forget_paste(cx: &gpui::App) {
    cx.write_to_clipboard(gpui::ClipboardItem::new_string(String::new()));
}

pub(crate) fn device_name() -> Option<String> {
    DEVICE_NAME.get().cloned()
}

pub(crate) fn open_website(text: &str) -> bool {
    HOST.get()
        .is_some_and(|host| (host.open_website)(text.as_ptr(), text.len()))
}

pub(crate) fn scan() {
    if let Some(host) = HOST.get() {
        (host.scan)();
    }
}

pub(crate) fn pick_file() {
    if let Some(host) = HOST.get() {
        (host.pick_file)();
    }
}

pub(crate) fn save_file(name: &str, data: &[u8]) -> bool {
    HOST.get()
        .is_some_and(|host| (host.save_file)(name.as_ptr(), name.len(), data.as_ptr(), data.len()))
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn factorseal_gpui_scanned(text: *const u8, length: usize) {
    let result = if text.is_null() || length > isize::MAX as usize {
        Scan::Unsupported
    } else {
        // The camera holds its UTF-8 buffer through the synchronous callback.
        let bytes = unsafe { std::slice::from_raw_parts(text, length) };
        std::str::from_utf8(bytes).map_or(Scan::Unsupported, qr::classify)
    };
    ui::scanned(result);
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn factorseal_gpui_file_picked(bytes: *const u8, length: usize) {
    let data = if bytes.is_null() || length as u64 > MAX_TRANSFER_FILE_BYTES {
        Vec::new()
    } else {
        // The document picker releases its Data after this call returns.
        unsafe { std::slice::from_raw_parts(bytes, length) }.to_vec()
    };
    ui::file_picked(Some(data));
}

#[unsafe(no_mangle)]
pub extern "C" fn factorseal_gpui_file_saved() {
    ui::file_saved();
}

#[unsafe(no_mangle)]
pub extern "C" fn factorseal_gpui_file_cancelled() {
    ui::file_picked(None);
}
