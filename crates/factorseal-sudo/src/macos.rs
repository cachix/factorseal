//! Darwin uses filesystem Unix sockets. A one-shot, administrator-authorized
//! helper enrolls the public key without a persistent privileged service.

use std::fs;
use std::io::{self, Read as _, Write as _};
use std::os::unix::fs::{DirBuilderExt as _, FileTypeExt as _, MetadataExt as _};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

use super::{EnrollmentRequest, current_uid, display_fingerprint, key_fingerprint, peer_uid, pins};

#[cfg(feature = "enrollment-service")]
mod helper;
mod policy;
#[cfg(feature = "enrollment-service")]
pub use helper::enroll_as_admin;

const HELPER: &str = "/Library/PrivilegedHelperTools/dev.factorseal.sudo/enroll";
const MODULE: &str = "/Library/PrivilegedHelperTools/dev.factorseal.sudo/pam_factorseal.so";
const SUDO: &str = "/private/etc/pam.d/sudo";
const LOCAL: &str = "/private/etc/pam.d/sudo_local";

fn directory(uid: u32) -> PathBuf {
    PathBuf::from(format!("/private/tmp/fs-sudo-{uid}"))
}

pub(super) fn socket_path(uid: u32, key: &[u8]) -> PathBuf {
    directory(uid).join(hex::encode(key_fingerprint(key)))
}

fn enrollment_path(uid: u32, pid: u32) -> PathBuf {
    directory(uid).join(format!("enroll-{pid}"))
}

pub(super) fn listen(key: &[u8]) -> io::Result<UnixListener> {
    ensure_directory()?;
    bind(&socket_path(current_uid(), key))
}

fn ensure_directory() -> io::Result<()> {
    let dir = directory(current_uid());
    match fs::DirBuilder::new().mode(0o700).create(&dir) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
        Err(e) => return Err(e),
    }
    let metadata = dir.symlink_metadata()?;
    if !metadata.is_dir() || metadata.uid() != current_uid() || metadata.mode() & 0o077 != 0 {
        return Err(io::Error::other("invalid sudo socket directory"));
    }
    Ok(())
}

fn bind(path: &Path) -> io::Result<UnixListener> {
    match UnixListener::bind(path) {
        Err(err) if err.kind() == io::ErrorKind::AddrInUse => {
            // Closing a Darwin listener leaves the socket node behind.
            let meta = path.symlink_metadata()?;
            if !meta.file_type().is_socket()
                || meta.uid() != current_uid()
                || !matches!(UnixStream::connect(path), Err(e) if e.kind() == io::ErrorKind::ConnectionRefused)
            {
                return Err(err);
            }
            fs::remove_file(path)?;
            UnixListener::bind(path)
        }
        result => result,
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum Status {
    MissingPackage,
    CustomPolicy,
    Managed([u8; 32]),
    Enrolled([u8; 32]),
    Unenrolled,
}

fn trusted_file(path: &Path) -> io::Result<bool> {
    if !pins::check_directory(
        path.parent()
            .ok_or_else(|| io::Error::other("missing parent"))?,
    )? {
        return Ok(false);
    }
    match path.symlink_metadata() {
        Ok(m) if m.is_file() && m.uid() == 0 && m.mode() & 0o022 == 0 => Ok(true),
        Ok(_) => Err(io::Error::other("unsafe sudo installation")),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e),
    }
}

fn interactive_pin(uid: u32) -> io::Result<Option<[u8; 32]>> {
    Ok(pins::read(Path::new(pins::ENROLLMENT_DIR), uid)?.map(|pin| key_fingerprint(&pin)))
}

pub fn status() -> io::Result<Status> {
    if !trusted_file(Path::new(MODULE))? || !trusted_file(Path::new(HELPER))? {
        return Ok(Status::MissingPackage);
    }
    if !trusted_file(Path::new(SUDO))? || !policy::stock(&fs::read_to_string(SUDO)?) {
        return Ok(Status::CustomPolicy);
    }
    let configured = trusted_file(Path::new(LOCAL))?;
    if configured && !policy::configured(&fs::read_to_string(LOCAL)?) {
        return Ok(Status::CustomPolicy);
    }
    if let Some(key) = super::managed_fingerprint()? {
        return Ok(if configured {
            Status::Managed(key)
        } else {
            Status::CustomPolicy
        });
    }
    if let Some(key) = interactive_pin(current_uid())? {
        return Ok(if configured {
            Status::Enrolled(key)
        } else {
            Status::CustomPolicy
        });
    }
    Ok(Status::Unenrolled)
}

/// Only the fixed, root-owned helper runs with administrator privileges.
/// The command and prompt contain only typed numeric IDs and hex fingerprints.
pub fn enroll(
    key: &[u8],
    sign: impl FnOnce(EnrollmentRequest) -> Result<Vec<u8>, String>,
) -> Result<[u8; 32], String> {
    let prior = match status().map_err(|e| e.to_string())? {
        Status::Unenrolled => None,
        Status::Enrolled(old) => Some(old),
        _ => return Err("Check the system sudo configuration before enrolling.".into()),
    };
    let fingerprint = key_fingerprint(key);
    change_pin(prior, Some(fingerprint), |mut stream| {
        let mut challenge = [0; 32];
        stream
            .read_exact(&mut challenge)
            .map_err(|e| e.to_string())?;
        let proof = sign(EnrollmentRequest {
            uid: current_uid(),
            challenge,
            fingerprint,
        })?;
        stream.write_all(key).map_err(|e| e.to_string())?;
        super::send_signature(stream, &proof).map_err(|e| e.to_string())
    })?;
    Ok(fingerprint)
}

/// Removal must work even when the user can no longer unlock the old vault.
pub fn revoke(expected: [u8; 32]) -> Result<(), String> {
    if status().map_err(|e| e.to_string())? != Status::Enrolled(expected) {
        return Err("The enrolled sudo key changed. Refresh Settings and try again.".into());
    }
    change_pin(Some(expected), None, |mut stream| {
        stream.write_all(&expected).map_err(|e| e.to_string())
    })
}

fn change_pin(
    prior: Option<[u8; 32]>,
    target: Option<[u8; 32]>,
    respond: impl FnOnce(UnixStream) -> Result<(), String>,
) -> Result<(), String> {
    let uid = current_uid();
    let pid = std::process::id();
    let (verb, fingerprint) = match (prior, target) {
        (Some(old), None) => ("disable", old),
        (Some(_), Some(new)) => ("replace", new),
        (None, Some(new)) => ("enable", new),
        (None, None) => return Err("No sudo key is enrolled.".into()),
    };
    ensure_directory().map_err(|e| e.to_string())?;
    let path = enrollment_path(uid, pid);
    let listener = bind(&path).map_err(|e| e.to_string())?;
    listener.set_nonblocking(true).map_err(|e| e.to_string())?;
    let previous = prior.map_or_else(|| "-".to_owned(), hex::encode);
    let prompt = format!(
        "Authenticate to {verb} FactorSeal sudo approvals for UID {uid}. Verify the key fingerprint. {}",
        display_fingerprint(&fingerprint)
    );
    let mut child = Command::new("/usr/bin/osascript")
        .args(["-e", include_str!("macos/enroll.applescript")])
        .args([
            uid.to_string(),
            pid.to_string(),
            target.map_or_else(|| "-".to_owned(), hex::encode),
            previous,
            prompt,
        ])
        .spawn()
        .map_err(|e| e.to_string())?;
    let deadline = Instant::now() + Duration::from_secs(125);
    let result = (|| {
        let mut respond = Some(respond);
        loop {
            if let Some(exit) = child.try_wait().map_err(|e| e.to_string())? {
                if exit.success()
                    && respond.is_none()
                    && interactive_pin(uid).map_err(|e| e.to_string())? == target
                {
                    return Ok(());
                }
                return Err(
                    "Sudo enrollment was cancelled or failed. Check Settings and try again."
                        .to_owned(),
                );
            }
            if Instant::now() >= deadline {
                return Err("Sudo enrollment timed out. Check Settings and try again.".to_owned());
            }
            match listener.accept() {
                Ok((stream, _)) if matches!(peer_uid(&stream), Ok(0)) => {
                    let Some(respond) = respond.take() else {
                        continue;
                    };
                    // Darwin can inherit nonblocking mode from the listener.
                    stream.set_nonblocking(false).map_err(|e| e.to_string())?;
                    let timeout = Some(Duration::from_secs(5));
                    stream
                        .set_read_timeout(timeout)
                        .map_err(|e| e.to_string())?;
                    stream
                        .set_write_timeout(timeout)
                        .map_err(|e| e.to_string())?;
                    respond(stream)?;
                }
                Ok(_) => {}
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(100));
                }
                Err(e) => return Err(e.to_string()),
            }
        }
    })();
    if result.is_err() {
        let _ = child.kill();
        let _ = child.wait();
    }
    let _ = fs::remove_file(path);
    result
}

#[cfg(all(test, feature = "enrollment-service"))]
mod tests {
    use super::*;

    #[test]
    fn only_a_stale_socket_can_be_replaced() {
        let dir = tempfile::tempdir_in("/private/tmp").unwrap();
        let path = dir.path().join("socket");
        let active = bind(&path).unwrap();
        assert!(bind(&path).is_err());
        drop(active);
        drop(bind(&path).unwrap());
        fs::remove_file(&path).unwrap();
        fs::write(&path, "keep").unwrap();
        assert!(bind(&path).is_err());
        assert_eq!(fs::read_to_string(&path).unwrap(), "keep");
        fs::remove_file(path).unwrap();
    }
}
