//! Native Android window, input and system services for the GPUI frontend.
#![allow(unsafe_code)]

use crate::api::{Platform, Request, Response, VaultState};
use crate::ui;
use gpui_mobile::android::{host, jni};
use jni22::errors::{Error, ThrowRuntimeExAndDefault};
use jni22::objects::{JByteArray, JByteBuffer, JIntArray, JObject, JString};
use jni22::{Env, EnvUnowned, JValue, jni_sig, jni_str};
use ndk::native_window::NativeWindow;

// The android-activity glue linked by GPUI looks up this symbol at library load
// even for a SurfaceView host. GpuiActivity starts the window via attach below.
#[unsafe(no_mangle)]
extern "Rust" fn android_main(_app: android_activity::AndroidApp) {}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_cachix_factorseal_android_GpuiActivity_attach(
    mut env: EnvUnowned<'_>,
    activity: JObject<'_>,
    id: u64,
    directory: JString<'_>,
    cache: JString<'_>,
    autofill: bool,
    request: JString<'_>,
) {
    env.with_env(|env| -> Result<(), Error> {
        let directory = directory.try_to_string(env)?;
        let pipelines = std::path::PathBuf::from(cache.try_to_string(env)?).join("pipelines");
        // SAFETY: the file is private to the app and load returns only what save wrote.
        unsafe {
            gpui_wgpu::set_pipeline_store(gpui_wgpu::PipelineStore {
                load: Box::new({
                    let file = pipelines.clone();
                    move || crate::pipelines::load(&file)
                }),
                save: Box::new(move |data| crate::pipelines::save(&pipelines, data)),
            });
        }
        if let Err(error) = host::set_activity(env, id, &activity) {
            env.throw(error)?;
            return Ok(());
        }
        // Only the Android authentication Activity may open a fill session.
        // Consume the request once so the host callback never retains credentials.
        let pending = std::sync::Mutex::new(if autofill {
            Some(zeroize::Zeroizing::new(request.try_to_string(env)?))
        } else {
            None
        });
        host::on_open_window(move |window, cx| {
            if window != id {
                return;
            }
            let request = pending
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .take();
            if autofill && request.is_none() {
                finish_autofill(None, None);
                return;
            }
            // GPUI logs at info level by default. Storage and sync then write tens of
            // thousands of lines about the vault to the system log and slow it down.
            log::set_max_level(log::LevelFilter::Warn);
            ui::launch(cx, directory.clone(), Platform::Android, request);
        });
        host::on_gpu_outcome(|outcome| {
            if outcome == host::GpuOutcome::Failed {
                action(jni_str!(jni = jni22, "graphicsUnavailable"));
            }
        });
        host::start(|_| {});
        Ok(())
    })
    .resolve::<ThrowRuntimeExAndDefault>();
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_cachix_factorseal_android_GpuiActivity_showSurface(
    env: EnvUnowned<'_>,
    _activity: JObject<'_>,
    id: u64,
    surface: JObject<'_>,
    density: f32,
) {
    // SAFETY: SurfaceHolder delivers a live android.view.Surface on this JNI frame.
    // NativeWindow takes its own reference, released before surfaceDestroyed returns.
    if let Some(window) =
        unsafe { NativeWindow::from_surface(env.as_raw().cast(), surface.as_raw().cast()) }
    {
        host::surface_created(id, window, density);
    }
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_cachix_factorseal_android_GpuiActivity_removeSurface(
    _env: EnvUnowned<'_>,
    _activity: JObject<'_>,
    id: u64,
) {
    host::surface_destroyed(id);
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_cachix_factorseal_android_GpuiActivity_closeWindow(
    _env: EnvUnowned<'_>,
    _activity: JObject<'_>,
    id: u64,
) {
    host::host_destroyed(id);
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_cachix_factorseal_android_GpuiActivity_active(
    _env: EnvUnowned<'_>,
    _activity: JObject<'_>,
    id: u64,
    active: bool,
) {
    if active {
        host::resumed(id);
    } else {
        host::paused(id);
    }
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_cachix_factorseal_android_GpuiActivity_foreground(
    _env: EnvUnowned<'_>,
    _activity: JObject<'_>,
) {
    ui::foreground();
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_cachix_factorseal_android_GpuiActivity_lock(
    _env: EnvUnowned<'_>,
    _activity: JObject<'_>,
) {
    ui::lock();
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_cachix_factorseal_android_GpuiActivity_background(
    _env: EnvUnowned<'_>,
    _activity: JObject<'_>,
) {
    ui::background();
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_cachix_factorseal_android_GpuiActivity_lockedFrameReady(
    _env: EnvUnowned<'_>,
    _activity: JObject<'_>,
) -> bool {
    ui::locked_frame_ready()
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_cachix_factorseal_android_GpuiActivity_navigateBack(
    _env: EnvUnowned<'_>,
    _activity: JObject<'_>,
) -> bool {
    if !ui::can_go_back() {
        return false;
    }
    ui::back();
    true
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_cachix_factorseal_android_GpuiActivity_hasBackTarget(
    _env: EnvUnowned<'_>,
    _activity: JObject<'_>,
) -> bool {
    ui::can_go_back()
}

pub(crate) fn sync_back_target() {
    action(jni_str!(jni = jni22, "syncBackTarget"));
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_cachix_factorseal_android_GpuiActivity_imeInset(
    _env: EnvUnowned<'_>,
    _activity: JObject<'_>,
    bottom: f32,
) {
    ui::keyboard_inset(bottom);
}

// Android 14 predictive back. Java calls these on the UI thread in gesture order.
#[unsafe(no_mangle)]
pub extern "system" fn Java_com_cachix_factorseal_android_GpuiActivity_backStarted(
    _env: EnvUnowned<'_>,
    _activity: JObject<'_>,
) -> bool {
    // At the root the gesture leaves the app. GPUI draws nothing for it.
    if !ui::can_go_back() {
        return false;
    }
    ui::back_gesture(ui::BackGesture::Start);
    true
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_cachix_factorseal_android_GpuiActivity_backProgressed(
    _env: EnvUnowned<'_>,
    _activity: JObject<'_>,
    progress: f32,
) {
    ui::back_gesture(ui::BackGesture::Progress(progress));
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_cachix_factorseal_android_GpuiActivity_backCancelled(
    _env: EnvUnowned<'_>,
    _activity: JObject<'_>,
) {
    ui::back_gesture(ui::BackGesture::Cancel);
}

/// False when no gesture owns the commit, for example after a lock. Java then
/// takes the ordinary back path so the press is never lost.
#[unsafe(no_mangle)]
pub extern "system" fn Java_com_cachix_factorseal_android_GpuiActivity_backCommitted(
    _env: EnvUnowned<'_>,
    _activity: JObject<'_>,
) -> bool {
    ui::back_gesture(ui::BackGesture::Commit)
}

/// Receives the Android 12 tonal palettes, or null on older phones.
#[unsafe(no_mangle)]
pub extern "system" fn Java_com_cachix_factorseal_android_GpuiActivity_systemColors(
    mut env: EnvUnowned<'_>,
    _activity: JObject<'_>,
    colors: JIntArray<'_>,
    contrast: f32,
) {
    env.with_env(|env| -> Result<(), Error> {
        let palette = if colors.as_raw().is_null() || colors.len(env)? != ui::SYSTEM_COLORS {
            None
        } else {
            let mut data = [0; ui::SYSTEM_COLORS];
            colors.get_region(env, 0, &mut data)?;
            Some(data)
        };
        ui::system_colors(palette, contrast);
        Ok(())
    })
    .resolve::<ThrowRuntimeExAndDefault>();
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_cachix_factorseal_android_GpuiSurface_touch(
    mut env: EnvUnowned<'_>,
    _surface: JObject<'_>,
    action: u32,
    index: u32,
    count: u32,
    points: JIntArray<'_>,
) -> bool {
    env.with_env(|env| -> Result<bool, Error> {
        // MotionEvent carries at most 32 pointers. Keep the hot path allocation-free.
        let mut pointers = [host::Pointer {
            id: 0,
            x: 0.,
            y: 0.,
        }; 32];
        let Some(pointers) = pointers.get_mut(..count as usize) else {
            return Ok(false);
        };
        let mut data = [0; 32 * 3];
        let data = &mut data[..pointers.len() * 3];
        points.get_region(env, 0, data)?;
        for (pointer, point) in pointers.iter_mut().zip(data.as_chunks::<3>().0) {
            pointer.id = point[0];
            pointer.x = f32::from_bits(point[1].cast_unsigned());
            pointer.y = f32::from_bits(point[2].cast_unsigned());
        }
        Ok(host::motion_event(action, index as usize, pointers))
    })
    .resolve::<ThrowRuntimeExAndDefault>()
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_cachix_factorseal_android_GpuiSurface_key(
    _env: EnvUnowned<'_>,
    _surface: JObject<'_>,
    code: i32,
    action: i32,
    modifiers: i32,
) {
    host::key(code, action, modifiers);
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_cachix_factorseal_android_GpuiSurface_ime(
    mut env: EnvUnowned<'_>,
    _surface: JObject<'_>,
    session: u64,
    kind: i32,
    text: JString<'_>,
    start: i32,
    end: i32,
) {
    env.with_env(|env| -> Result<(), Error> {
        host::ime_event(
            session,
            kind,
            text.try_to_string(env)?,
            usize::try_from(start).unwrap_or_default(),
            usize::try_from(end).unwrap_or_default(),
        );
        Ok(())
    })
    .resolve::<ThrowRuntimeExAndDefault>();
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_cachix_factorseal_android_DocumentPicker_picked(
    mut env: EnvUnowned<'_>,
    _picker: JObject<'_>,
    bytes: JByteArray<'_>,
) {
    env.with_env(|env| -> Result<(), Error> {
        let data = if bytes.as_raw().is_null() {
            None
        } else {
            Some(env.convert_byte_array(&bytes)?)
        };
        ui::file_picked(data);
        Ok(())
    })
    .resolve::<ThrowRuntimeExAndDefault>();
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_cachix_factorseal_android_DocumentPicker_saved(
    _env: EnvUnowned<'_>,
    _picker: JObject<'_>,
) {
    ui::file_saved();
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_cachix_factorseal_android_CodeScanner_frame(
    mut env: EnvUnowned<'_>,
    _scanner: JObject<'_>,
    pixels: JByteBuffer<'_>,
    width: u32,
    height: u32,
    stride: u32,
) -> bool {
    env.with_env(|env| -> Result<bool, Error> {
        let address = env.get_direct_buffer_address(&pixels)?;
        let capacity = env.get_direct_buffer_capacity(&pixels)?;
        // SAFETY: the camera image reader keeps the luminance plane alive for this call.
        let bytes = unsafe { std::slice::from_raw_parts(address, capacity) };
        Ok(ui::scan_frame(|| {
            crate::qr::scan(bytes, width as usize, height as usize, stride as usize)
        }))
    })
    .resolve::<ThrowRuntimeExAndDefault>()
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_cachix_factorseal_android_CodeScanner_cancelled(
    _env: EnvUnowned<'_>,
    _scanner: JObject<'_>,
) {
    ui::cancel_scan();
}

fn with_activity<T: Default>(f: impl FnOnce(&mut Env<'_>, &JObject<'_>) -> Result<T, Error>) -> T {
    jni::with_env(|env| {
        let activity = jni::activity(env)?;
        let result = f(env, &activity);
        if env.exception_check() {
            env.exception_clear();
        }
        result.map_err(|e| e.to_string())
    })
    .unwrap_or_default()
}

pub(crate) fn copy(text: &str, seconds: u64) -> bool {
    with_activity(|env, activity| {
        let seconds = i64::try_from(seconds).unwrap_or(i64::MAX);
        let text = env.new_string(text)?;
        env.call_method(
            activity,
            jni_str!(jni = jni22, "copySecret"),
            jni_sig!(jni = jni22, "(Ljava/lang/String;J)Z"),
            &[JValue::Object(&text), JValue::Long(seconds)],
        )?
        .z()
    })
}

pub(crate) fn open_website(text: &str) -> bool {
    with_activity(|env, activity| {
        let text = env.new_string(text)?;
        env.call_method(
            activity,
            jni_str!(jni = jni22, "openWebsite"),
            jni_sig!(jni = jni22, "(Ljava/lang/String;)Z"),
            &[JValue::Object(&text)],
        )?
        .z()
    })
}

pub(crate) fn page_color(color: gpui::Hsla, dark: bool) {
    let color = gpui::hsla_to_rgba(color).into_format::<u8, u8>();
    let color = i32::from_be_bytes([255, color.red, color.green, color.blue]);
    with_activity(|env, activity| {
        env.call_method(
            activity,
            jni_str!(jni = jni22, "pageColor"),
            jni_sig!(jni = jni22, "(IZ)V"),
            &[JValue::Int(color), JValue::Bool(dark)],
        )?
        .v()
    });
}

pub(crate) fn biometric_available() -> bool {
    with_activity(|env, activity| {
        env.call_method(
            activity,
            jni_str!(jni = jni22, "biometricAvailable"),
            jni_sig!(jni = jni22, "()Z"),
            &[],
        )?
        .z()
    })
}

fn text(name: &jni22::strings::JNIStr) -> Option<String> {
    with_activity(|env, activity| {
        let text = env
            .call_method(
                activity,
                name,
                jni_sig!(jni = jni22, "()Ljava/lang/String;"),
                &[],
            )?
            .l()?;
        if text.is_null() {
            return Ok(None);
        }
        let text = env.cast_local::<JString>(text)?;
        text.try_to_string(env).map(Some)
    })
}

pub(crate) fn device_name() -> Option<String> {
    text(jni_str!(jni = jni22, "deviceName"))
}

// GPUI's own Android clipboard stays inside the process.
pub(crate) fn paste(_: &gpui::App) -> Option<String> {
    text(jni_str!(jni = jni22, "pasteText"))
}

pub(crate) fn hold_feedback() {
    action(jni_str!(jni = jni22, "holdFeedback"));
}

pub(crate) fn forget_paste(_: &gpui::App) {
    action(jni_str!(jni = jni22, "forgetPaste"));
}

fn action(name: &jni22::strings::JNIStr) {
    with_activity(|env, activity| {
        env.call_method(activity, name, jni_sig!(jni = jni22, "()V"), &[])?
            .v()
    });
}

// Shared with GpuiSurface. No field values or identifiers cross this bridge.
#[derive(Clone, Copy, PartialEq, Eq)]
#[repr(i32)]
pub(crate) enum EditorHint {
    Done = 0,
    Next = 1,
    NumericNext = 2,
    Newline = 3,
    Search = 4,
}

pub(crate) fn editor_hint(hint: EditorHint, reopen: bool) {
    with_activity(|env, activity| {
        env.call_method(
            activity,
            jni_str!(jni = jni22, "gpuiEditorHint"),
            jni_sig!(jni = jni22, "(I)V"),
            &[JValue::Int(hint as i32)],
        )?
        .v()
    });
    if reopen {
        // Run through the host so the dismissed session is retired and
        // subsequent compositions can only reach the new input.
        jni::show_keyboard_android(gpui_mobile::KeyboardType::Default);
    }
}

pub(crate) fn clear_clipboard() {
    action(jni_str!(jni = jni22, "clearCopiedSecret"));
}

pub(crate) fn cancel_requests() {
    action(jni_str!(jni = jni22, "cancelRequests"));
}

pub(crate) fn autofill_enabled() -> bool {
    with_activity(|env, activity| {
        env.call_method(
            activity,
            jni_str!(jni = jni22, "autofillEnabled"),
            jni_sig!(jni = jni22, "()Z"),
            &[],
        )?
        .z()
    })
}

/// Android supports Autofill here, and FactorSeal does not provide it yet.
pub(crate) fn autofill_offered() -> bool {
    with_activity(|env, activity| {
        env.call_method(
            activity,
            jni_str!(jni = jni22, "autofillOffered"),
            jni_sig!(jni = jni22, "()Z"),
            &[],
        )?
        .z()
    })
}

pub(crate) fn enable_autofill() {
    action(jni_str!(jni = jni22, "enableAutofill"));
}

pub(crate) fn scan() {
    action(jni_str!(jni = jni22, "scan"));
}

pub(crate) fn pick_file() {
    action(jni_str!(jni = jni22, "pickFile"));
}

pub(crate) fn save_file(name: &str, data: &[u8]) -> bool {
    with_activity(|env, activity| {
        let name = env.new_string(name)?;
        let data = env.byte_array_from_slice(data)?;
        env.call_method(
            activity,
            jni_str!(jni = jni22, "saveFile"),
            jni_sig!(jni = jni22, "(Ljava/lang/String;[B)V"),
            &[JValue::Object(&name), JValue::Object(&data)],
        )?;
        Ok(true)
    })
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_cachix_factorseal_android_FactorSealAutofill_ready(
    mut env: EnvUnowned<'_>,
    _class: jni22::objects::JClass<'_>,
    directory: JString<'_>,
) -> bool {
    env.with_env(|env| -> Result<bool, Error> {
        let request = Request::Start { directory: directory.try_to_string(env)?, platform: Platform::Android };
        Ok(matches!(crate::dispatch(request), Ok(Response::Status(status)) if status.vault != VaultState::Absent))
    }).resolve::<ThrowRuntimeExAndDefault>()
}

pub(crate) fn finish_autofill(username: Option<&str>, password: Option<&str>) {
    with_activity(|env, activity| {
        let username = username
            .map(|s| env.new_string(s))
            .transpose()?
            .unwrap_or(JString::null());
        let password = password
            .map(|s| env.new_string(s))
            .transpose()?
            .unwrap_or(JString::null());
        env.call_method(
            activity,
            jni_str!(jni = jni22, "gpuiFinishAutofill"),
            jni_sig!(jni = jni22, "(Ljava/lang/String;Ljava/lang/String;)V"),
            &[JValue::Object(&username), JValue::Object(&password)],
        )?
        .v()
    });
}
