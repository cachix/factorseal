//! Privileged PAM entry points. The system pins one public key per UID.
#![allow(unsafe_code)] // Only PAM's C ABI crosses into this module.

use std::ffi::{CStr, c_char, c_int, c_void};
#[cfg(target_os = "linux")]
use std::fs::File;
use std::io::{self, Read as _, Write as _};
use std::path::Path;
use std::time::{Duration, Instant};

use nix::unistd::{User, geteuid, getuid};

use super::pins::{self, DECLARATIVE_DIR, ENROLLMENT_DIR, PublicKey};
use super::{
    APPROVAL_TIMEOUT, BUSY, MAX_INVOCATION_BYTES, Request, SIGNATURE_BYTES, connect_desktop,
    invalid_data, verify_signature,
};

const PAM_SUCCESS: c_int = 0;
const PAM_IGNORE: c_int = 25;
const PAM_ABORT: c_int = 26;
const PAM_SERVICE: c_int = 1;
const PAM_USER: c_int = 2;
const PAM_RUSER: c_int = 8;
#[cfg(target_os = "linux")]
const PAM_ERROR_MSG: c_int = 3;

unsafe extern "C" {
    fn pam_get_item(handle: *mut c_void, kind: c_int, value: *mut *const c_void) -> c_int;
    #[cfg(target_os = "macos")]
    fn pam_error(handle: *mut c_void, format: *const c_char, ...) -> c_int;
    #[cfg(target_os = "linux")]
    fn pam_prompt(
        handle: *mut c_void,
        style: c_int,
        response: *mut *mut c_char,
        format: *const c_char,
        ...
    ) -> c_int;
}

fn report(handle: *mut c_void, message: &CStr) {
    // SAFETY: Linux-PAM's pam_error macro uses pam_prompt with a null response.
    // The live handle and NUL-terminated message remain valid through the call.
    unsafe {
        #[cfg(target_os = "macos")]
        pam_error(handle, c"%s".as_ptr(), message.as_ptr());
        #[cfg(target_os = "linux")]
        pam_prompt(
            handle,
            PAM_ERROR_MSG,
            std::ptr::null_mut(),
            c"%s".as_ptr(),
            message.as_ptr(),
        );
    }
}

#[unsafe(no_mangle)]
extern "C" fn pam_sm_authenticate(
    handle: *mut c_void,
    _flags: c_int,
    option_count: c_int,
    options: *const *const c_char,
) -> c_int {
    match std::panic::catch_unwind(|| {
        #[cfg(target_os = "macos")]
        return openpam::dispatch(handle, option_count, options);
        #[cfg(target_os = "linux")]
        authenticate(handle, allow_enrollment(option_count, options)?)
    }) {
        Ok(Ok(true)) => PAM_SUCCESS,
        Ok(Ok(false)) => PAM_IGNORE,
        _ => PAM_ABORT,
    }
}

#[unsafe(no_mangle)]
extern "C" fn pam_sm_setcred(
    _handle: *mut c_void,
    _flags: c_int,
    _argc: c_int,
    _argv: *const *const c_char,
) -> c_int {
    PAM_SUCCESS
}

#[cfg(target_os = "linux")]
fn allow_enrollment(option_count: c_int, options: *const *const c_char) -> io::Result<bool> {
    match option_count {
        0 => Ok(false),
        1 if !options.is_null() => {
            // SAFETY: Linux-PAM supplies an array of option_count NUL-terminated arguments.
            if unsafe {
                !(*options).is_null() && CStr::from_ptr(*options).to_bytes() == b"allow_enrollment"
            } {
                return Ok(true);
            }
            Err(io::Error::other("invalid FactorSeal sudo PAM option"))
        }
        _ => Err(io::Error::other("invalid FactorSeal sudo PAM options")),
    }
}

// OpenPAM lacks Linux's [success=done ignore=ignore default=die]. A requisite
// rule verifies the request and terminates on failure. The following sufficient
// rule consumes its single-use result on the same handle, without prompting twice.
#[cfg(target_os = "macos")]
mod openpam {
    use super::{CStr, PAM_SUCCESS, authenticate, c_char, c_int, c_void, io};

    const NAME: &CStr = c"dev.factorseal.sudo.approved";
    static APPROVED: u8 = 1;
    unsafe extern "C" {
        fn pam_set_data(
            handle: *mut c_void,
            name: *const c_char,
            data: *mut c_void,
            cleanup: Option<unsafe extern "C" fn(*mut c_void, *mut c_void, c_int)>,
        ) -> c_int;
        fn pam_get_data(
            handle: *mut c_void,
            name: *const c_char,
            data: *mut *const c_void,
        ) -> c_int;
    }

    fn remember(handle: *mut c_void, approved: bool) -> io::Result<()> {
        let value = if approved {
            std::ptr::from_ref(&APPROVED).cast_mut().cast()
        } else {
            std::ptr::null_mut()
        };
        // SAFETY: OpenPAM stores an opaque pointer. The marker is static and needs no cleanup.
        if unsafe { pam_set_data(handle, NAME.as_ptr(), value, None) } != PAM_SUCCESS {
            return Err(io::Error::other("could not save sudo result"));
        }
        Ok(())
    }

    pub(super) fn dispatch(
        handle: *mut c_void,
        count: c_int,
        options: *const *const c_char,
    ) -> io::Result<bool> {
        if handle.is_null() || count != 1 || options.is_null() {
            return Err(io::Error::other("invalid FactorSeal OpenPAM rule"));
        }
        // SAFETY: PAM provides count NUL-terminated option strings.
        let option = unsafe { *options };
        if option.is_null() {
            return Err(io::Error::other("missing FactorSeal OpenPAM option"));
        }
        // SAFETY: this is the non-null option provided by PAM.
        let option = unsafe { CStr::from_ptr(option) };
        match option.to_bytes() {
            b"verify" => {
                remember(handle, false)?;
                let approved = authenticate(handle, true)?;
                if approved {
                    remember(handle, true)?;
                }
                Ok(approved)
            }
            b"complete" => {
                let mut value = std::ptr::null();
                // SAFETY: this is the current PAM handle and a writable output slot.
                let status = unsafe { pam_get_data(handle, NAME.as_ptr(), &raw mut value) };
                remember(handle, false)?;
                Ok(status == PAM_SUCCESS && value == std::ptr::from_ref(&APPROVED).cast())
            }
            _ => Err(io::Error::other("unknown FactorSeal OpenPAM option")),
        }
    }

    #[test]
    fn completion_is_bound_to_one_handle_and_consumed_once() {
        // Start transactions only. No system authentication or conversation runs.
        #[repr(C)]
        struct Conversation {
            callback: unsafe extern "C" fn(
                c_int,
                *const *const c_void,
                *mut *mut c_void,
                *mut c_void,
            ) -> c_int,
            data: *mut c_void,
        }
        unsafe extern "C" {
            fn openpam_nullconv(
                n: c_int,
                messages: *const *const c_void,
                replies: *mut *mut c_void,
                data: *mut c_void,
            ) -> c_int;
            fn pam_start(
                service: *const c_char,
                user: *const c_char,
                conv: *const Conversation,
                handle: *mut *mut c_void,
            ) -> c_int;
            fn pam_end(handle: *mut c_void, status: c_int) -> c_int;
        }
        let start = || {
            let mut handle = std::ptr::null_mut();
            let conv = Conversation {
                callback: openpam_nullconv,
                data: std::ptr::null_mut(),
            };
            // SAFETY: OpenPAM copies the conversation and initializes the handle.
            let status = unsafe {
                pam_start(
                    c"sudo".as_ptr(),
                    c"test".as_ptr(),
                    &raw const conv,
                    &raw mut handle,
                )
            };
            assert_eq!(status, PAM_SUCCESS);
            handle
        };
        let first = start();
        let second = start();
        let option = c"complete".as_ptr();
        let complete = |handle| super::pam_sm_authenticate(handle, 0, 1, &raw const option);
        assert_eq!(complete(first), super::PAM_IGNORE);
        remember(first, true).unwrap();
        assert_eq!(complete(second), super::PAM_IGNORE);
        assert_eq!(complete(first), PAM_SUCCESS);
        assert_eq!(complete(first), super::PAM_IGNORE);
        for handle in [first, second] {
            // SAFETY: each handle is freed exactly once, after its final use.
            assert_eq!(unsafe { pam_end(handle, PAM_SUCCESS) }, PAM_SUCCESS);
        }
    }
}

fn authenticate(handle: *mut c_void, allow_enrollment: bool) -> io::Result<bool> {
    if handle.is_null() || !geteuid().is_root() {
        return Err(io::Error::other("sudo PAM requires a privileged handle"));
    }
    let service = pam_string(handle, PAM_SERVICE)?;
    if !matches!(service.as_deref(), Some("sudo" | "sudo-i")) {
        return Ok(false);
    }
    let user = pam_string(handle, PAM_USER)?;
    let caller = pam_string(handle, PAM_RUSER)?;
    let Some(caller) = caller.filter(|name| user.as_deref() == Some(name)) else {
        return Ok(false);
    };
    let account =
        User::from_name(&caller)?.ok_or_else(|| io::Error::other("unknown sudo account"))?;
    if account.uid.is_root() || (!getuid().is_root() && getuid() != account.uid) {
        return Ok(false);
    }
    let uid = account.uid.as_raw();
    let Some(key) = effective_pin(uid, allow_enrollment)? else {
        return Ok(false);
    };
    let mut challenge = [0; 32];
    getrandom::fill(&mut challenge).map_err(|error| io::Error::other(error.to_string()))?;
    let request = Request {
        uid,
        challenge,
        invocation: sudo_invocation().inspect_err(|error| {
            if error.kind() == io::ErrorKind::InvalidData {
                report(handle, c"FactorSeal cannot display the full sudo command. Shorten it or split it into smaller commands.");
            }
        })?,
    };
    exchange(&request, &key).inspect_err(|error| {
        if error.kind() == io::ErrorKind::ResourceBusy {
            report(
                handle,
                c"FactorSeal is handling another sudo request. Finish it and try again.",
            );
        }
    })?;
    // The administrator may have revoked or replaced the key while the
    // prompt was open. A disappearing pin must abort this transaction.
    if effective_pin(uid, allow_enrollment)?.as_ref() != Some(&key) {
        return Err(io::Error::other("sudo key changed during approval"));
    }
    Ok(true)
}

fn effective_pin(uid: u32, allow_enrollment: bool) -> io::Result<Option<PublicKey>> {
    match pins::read(Path::new(DECLARATIVE_DIR), uid)? {
        None if allow_enrollment => pins::read(Path::new(ENROLLMENT_DIR), uid),
        key => Ok(key),
    }
}

fn pam_string(handle: *mut c_void, kind: c_int) -> io::Result<Option<String>> {
    let mut value = std::ptr::null();
    // SAFETY: PAM supplied the live handle and these item types are strings.
    if unsafe { pam_get_item(handle, kind, &raw mut value) } != PAM_SUCCESS {
        return Err(io::Error::other("could not read a sudo PAM item"));
    }
    if value.is_null() {
        return Ok(None);
    }
    // SAFETY: a successful string item lookup returns a NUL-terminated string
    // valid until the handle or the item is modified. Copy it before returning.
    let value = unsafe { CStr::from_ptr(value.cast()) };
    Ok(Some(value.to_str().map_err(invalid_data)?.to_owned()))
}

#[cfg(target_os = "linux")]
fn sudo_invocation() -> io::Result<String> {
    let mut cmdline = Vec::new();
    File::open("/proc/self/cmdline")?
        .take(MAX_INVOCATION_BYTES as u64 + 1)
        .read_to_end(&mut cmdline)?;
    format_invocation(&cmdline)
}

#[cfg(target_os = "macos")]
fn sudo_invocation() -> io::Result<String> {
    use std::os::unix::ffi::OsStrExt as _;

    // Darwin exposes the enclosing process's argv through the system runtime.
    let mut cmdline = Vec::new();
    for arg in std::env::args_os() {
        if cmdline.len() + arg.len() >= MAX_INVOCATION_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "sudo command too long",
            ));
        }
        cmdline.extend_from_slice(arg.as_bytes());
        cmdline.push(0);
    }
    format_invocation(&cmdline)
}

fn format_invocation(cmdline: &[u8]) -> io::Result<String> {
    let incomplete = || {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "cannot display complete sudo invocation",
        )
    };
    if cmdline.len() > MAX_INVOCATION_BYTES {
        return Err(incomplete());
    }
    let mut args = cmdline
        .strip_suffix(b"\0")
        .ok_or_else(incomplete)?
        .split(|byte| *byte == 0);
    let program = args
        .next()
        .filter(|arg| !arg.is_empty())
        .ok_or_else(incomplete)?;
    // sudoedit implies edit mode even when the argument list contains no -e.
    let mut invocation = if program.rsplit(|byte| *byte == b'/').next() == Some(b"sudoedit") {
        String::from("sudoedit")
    } else {
        String::from("sudo")
    };
    for argument in args {
        invocation.push_str(" \"");
        invocation.extend(
            argument
                .iter()
                .flat_map(|byte| std::ascii::escape_default(*byte))
                .map(char::from),
        );
        invocation.push('"');
        if invocation.len() > MAX_INVOCATION_BYTES {
            return Err(incomplete());
        }
    }
    Ok(invocation)
}

fn exchange(request: &Request, key: &PublicKey) -> io::Result<()> {
    let mut stream = connect_desktop(request.uid, key)?;
    stream.set_write_timeout(Some(Duration::from_secs(2)))?;
    let payload = request.payload()?;
    stream.write_all(&payload)?;
    let deadline = Instant::now() + APPROVAL_TIMEOUT;
    let mut signature = [0; SIGNATURE_BYTES];
    let mut remaining = signature.as_mut_slice();
    while !remaining.is_empty() {
        let timeout = deadline.saturating_duration_since(Instant::now());
        if timeout.is_zero() {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "sudo approval timed out",
            ));
        }
        stream.set_read_timeout(Some(timeout))?;
        let received = stream.read(remaining)?;
        if received == 0 {
            let size = SIGNATURE_BYTES - remaining.len();
            if &signature[..size] == BUSY {
                return Err(io::ErrorKind::ResourceBusy.into());
            }
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "sudo approval closed",
            ));
        }
        remaining = &mut remaining[received..];
    }
    verify_signature(key, &payload, &signature)
}

#[cfg(test)]
mod tests {
    use ml_dsa::{
        KeyExport as _, KeyInit as _, Keypair as _, MlDsa65, Seed, Signature,
        SignatureEncoding as _, Signer as _, SigningKey,
    };

    use super::*;

    #[test]
    fn invocation_preserves_edit_mode_and_empty_arguments() {
        for program in ["sudoedit", "/run/wrappers/bin/sudoedit"] {
            let line = format!("{program}\0/etc/hosts\0");
            assert_eq!(
                format_invocation(line.as_bytes()).unwrap(),
                r#"sudoedit "/etc/hosts""#
            );
        }
        assert_eq!(
            format_invocation(b"/bin/sudo\0-e\0\0").unwrap(),
            r#"sudo "-e" """#
        );
        assert!(format_invocation(b"sudo\0incomplete").is_err());
    }

    #[test]
    fn invocation_limit_applies_after_escaping_without_truncating() {
        let line = |arg: &str| format!("sudo\0{arg}\0");
        let exact = "x".repeat(MAX_INVOCATION_BYTES - 7);
        assert_eq!(
            format_invocation(line(&exact).as_bytes()).unwrap().len(),
            MAX_INVOCATION_BYTES
        );
        assert!(format_invocation(line(&(exact + "x")).as_bytes()).is_err());
        assert!(
            format_invocation(line(&"\n".repeat(MAX_INVOCATION_BYTES / 2)).as_bytes()).is_err()
        );
    }

    #[test]
    fn approval_requires_the_enrolled_key_and_the_exact_request() {
        let key = SigningKey::<MlDsa65>::new(&Seed::from([9; 32]));
        let other_key = SigningKey::<MlDsa65>::new(&Seed::from([8; 32]));
        let public: PublicKey = key.verifying_key().to_bytes().into();
        let request = Request {
            uid: 1000,
            challenge: [1; 32],
            invocation: "sudo \"id\"".into(),
        };
        let payload = request.payload().unwrap();
        let signature: Signature<MlDsa65> = key.sign(&payload);
        verify_signature(&public, &payload, &signature.to_bytes()).unwrap();
        let forged: Signature<MlDsa65> = other_key.sign(&payload);
        assert!(verify_signature(&public, &payload, &forged.to_bytes()).is_err());
        let later = Request {
            challenge: [2; 32],
            ..request
        }
        .payload()
        .unwrap();
        assert!(verify_signature(&public, &later, &signature.to_bytes()).is_err());
        assert!(verify_signature(&public, &payload, &[]).is_err());
    }

    #[test]
    fn pam_exchange_verifies_a_signature_received_over_the_local_socket() {
        let uid = super::super::current_uid();
        if uid == 0 {
            return;
        }
        let key = SigningKey::<MlDsa65>::new(&Seed::from([17; 32]));
        let public: PublicKey = key.verifying_key().to_bytes().into();
        let listener = super::super::listen(&public).unwrap();
        let request = Request {
            uid,
            challenge: [19; 32],
            invocation: "sudo \"-v\"".into(),
        };
        let expected = request.clone();
        let signer = std::thread::spawn(move || {
            let (socket, _) = listener.accept().unwrap();
            let received = Request::read(&socket).unwrap();
            assert_eq!(received, expected);
            let signature: Signature<MlDsa65> = key.sign(&received.payload().unwrap());
            super::super::send_signature(socket, &signature.to_bytes()).unwrap();
        });
        exchange(&request, &public).unwrap();
        signer.join().unwrap();
    }
}
