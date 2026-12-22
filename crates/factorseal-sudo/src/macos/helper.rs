//! Single-use helper launched by macOS after administrator authorization.

use std::fs::{self, OpenOptions, Permissions};
use std::io::{self, Read as _, Write as _};
use std::os::unix::fs::{DirBuilderExt as _, OpenOptionsExt as _, PermissionsExt as _};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::time::Duration;

use nix::sys::socket::{getsockopt, sockopt::LocalPeerPid};
use nix::unistd::geteuid;

use super::{HELPER, LOCAL, MODULE, SUDO, enrollment_path, interactive_pin, policy, trusted_file};
use crate::{
    EnrollmentRequest, PUBLIC_KEY_BYTES, SIGNATURE_BYTES, connect_desktop, invalid_data,
    key_fingerprint, peer_uid, pins, verify_signature,
};

fn check_peer(stream: &UnixStream, uid: u32, pid: u32) -> io::Result<()> {
    if peer_uid(stream)? != uid || u32::try_from(getsockopt(stream, LocalPeerPid)?) != Ok(pid) {
        return Err(io::Error::other(
            "enrollment requires the requesting Desktop",
        ));
    }
    Ok(())
}

fn ensure_policy() -> io::Result<()> {
    if !trusted_file(Path::new(MODULE))?
        || !trusted_file(Path::new(HELPER))?
        || !trusted_file(Path::new(SUDO))?
        || !policy::stock(&fs::read_to_string(SUDO)?)
    {
        return Err(io::Error::other("unsupported sudo installation"));
    }
    if trusted_file(Path::new(LOCAL))? {
        return if policy::configured(&fs::read_to_string(LOCAL)?) {
            Ok(())
        } else {
            Err(io::Error::other(
                "preserving existing sudo_local configuration",
            ))
        };
    }

    // Only create a missing include. Never replace an administrator's file.
    let mut file = tempfile::NamedTempFile::new_in("/private/etc/pam.d")?;
    file.write_all(policy::RULES.as_bytes())?;
    file.as_file()
        .set_permissions(Permissions::from_mode(0o644))?;
    file.as_file().sync_all()?;
    file.persist_noclobber(LOCAL)?;
    Ok(())
}

fn prove_key(mut stream: UnixStream, uid: u32, expected: [u8; 32]) -> io::Result<pins::PublicKey> {
    let timeout = Some(Duration::from_secs(10));
    stream.set_read_timeout(timeout)?;
    stream.set_write_timeout(timeout)?;
    let mut challenge = [0; 32];
    getrandom::fill(&mut challenge).map_err(|e| io::Error::other(e.to_string()))?;
    stream.write_all(&challenge)?;
    let mut key = [0; PUBLIC_KEY_BYTES];
    let mut signature = [0; SIGNATURE_BYTES];
    stream.read_exact(&mut key)?;
    stream.read_exact(&mut signature)?;
    if key_fingerprint(&key) != expected {
        return Err(io::Error::other(
            "the administrator approved a different key",
        ));
    }
    let request = EnrollmentRequest {
        uid,
        fingerprint: expected,
        challenge,
    };
    verify_signature(&key, &request.payload(), &signature)?;
    Ok(key)
}

fn confirm_revocation(mut stream: UnixStream, previous: &str) -> io::Result<[u8; 32]> {
    let mut expected = [0; 32];
    hex::decode_to_slice(previous, &mut expected).map_err(invalid_data)?;
    stream.set_read_timeout(Some(Duration::from_secs(5)))?;
    let mut confirmed = [0; 32];
    stream.read_exact(&mut confirmed)?;
    if confirmed != expected {
        return Err(io::Error::other(
            "Desktop requested removal of a different sudo key",
        ));
    }
    Ok(expected)
}

fn lock_enrollment(dir: &Path) -> io::Result<fs::File> {
    let lock = OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .mode(0o600)
        .custom_flags(nix::libc::O_NOFOLLOW)
        .open(dir.join(".enroll.lock"))?;
    lock.lock()?;
    Ok(lock)
}

pub fn enroll_as_admin() -> io::Result<()> {
    if !geteuid().is_root() {
        return Err(io::Error::other("administrator authorization required"));
    }
    let args: Vec<_> = std::env::args().skip(1).collect();
    let [uid, pid, fingerprint, previous] = args.as_slice() else {
        return Err(io::Error::other("invalid enrollment request"));
    };
    let uid: u32 = uid.parse().map_err(invalid_data)?;
    let pid: u32 = pid.parse().map_err(invalid_data)?;
    if matches!(uid, 0 | u32::MAX) || pid == 0 {
        return Err(io::Error::other("invalid enrollment identity"));
    }
    let stream = UnixStream::connect(enrollment_path(uid, pid))?;
    check_peer(&stream, uid, pid)?;
    let dir = Path::new(pins::ENROLLMENT_DIR);
    // A missing target requests removal. Never create or change PAM policy
    // during revocation, since it is shared by all enrolled accounts.
    if fingerprint == "-" {
        let expected = confirm_revocation(stream, previous)?;
        pins::check_revocation(uid, &expected)?;
        let _lock = lock_enrollment(dir)?;
        return pins::revoke(uid, &expected);
    }
    let mut expected = [0; 32];
    hex::decode_to_slice(fingerprint, &mut expected).map_err(invalid_data)?;
    let key = prove_key(stream, uid, expected)?;
    for path in [Path::new("/private/etc/factorseal"), dir] {
        if !pins::check_directory(path)? {
            fs::DirBuilder::new().mode(0o755).create(path)?;
            fs::set_permissions(path, Permissions::from_mode(0o755))?;
        }
    }
    let _lock = lock_enrollment(dir)?;
    if pins::read(Path::new(pins::DECLARATIVE_DIR), uid)?.is_some()
        || interactive_pin(uid)?.map_or_else(|| "-".to_owned(), hex::encode) != *previous
    {
        return Err(io::Error::other(
            "sudo enrollment changed during authorization",
        ));
    }
    check_peer(&connect_desktop(uid, &key)?, uid, pid)?;
    ensure_policy()?;
    pins::write(dir, uid, &key)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ml_dsa::{
        KeyExport as _, KeyInit as _, Keypair as _, MlDsa65, Seed, Signature,
        SignatureEncoding as _, Signer as _, SigningKey,
    };

    #[test]
    fn revocation_requires_desktop_to_confirm_the_displayed_key() {
        let fingerprint = [7; 32];
        for (previous, accept) in [
            (hex::encode(fingerprint), true),
            (hex::encode([8; 32]), false),
            ("-".into(), false),
        ] {
            let (admin, mut desktop) = UnixStream::pair().unwrap();
            desktop.write_all(&fingerprint).unwrap();
            assert_eq!(confirm_revocation(admin, &previous).is_ok(), accept);
        }
    }

    #[test]
    fn check_desktop_identity_on_a_darwin_socket() {
        let dir = tempfile::tempdir_in("/private/tmp").unwrap();
        let path = dir.path().join("enroll");
        let _listener = std::os::unix::net::UnixListener::bind(&path).unwrap();
        let client = UnixStream::connect(&path).unwrap();
        let uid = crate::current_uid();
        let pid = std::process::id();
        check_peer(&client, uid, pid).unwrap();
        assert!(check_peer(&client, uid, pid + 1).is_err());
        assert!(check_peer(&client, uid + 1, pid).is_err());
    }

    #[test]
    fn enrollment_checks_the_public_key_and_account() {
        let key = SigningKey::<MlDsa65>::new(&Seed::from([37; 32]));
        let public: pins::PublicKey = key.verifying_key().to_bytes().into();
        let fingerprint = key_fingerprint(&public);
        for (uid, expected, accept) in [
            (501, fingerprint, true),
            (502, fingerprint, false),
            (501, [0; 32], false),
        ] {
            let (admin, mut desktop) = UnixStream::pair().unwrap();
            std::thread::scope(|scope| {
                let key = &key;
                scope.spawn(move || {
                    let mut challenge = [0; 32];
                    desktop.read_exact(&mut challenge).unwrap();
                    let payload = EnrollmentRequest {
                        uid: 501,
                        challenge,
                        fingerprint,
                    }
                    .payload();
                    let proof: Signature<MlDsa65> = key.sign(&payload);
                    desktop.write_all(&public).unwrap();
                    crate::send_signature(desktop, &proof.to_bytes()).unwrap();
                });
                assert_eq!(prove_key(admin, uid, expected).is_ok(), accept);
            });
        }
    }
}
