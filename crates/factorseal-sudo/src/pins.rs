use std::fs::OpenOptions;
use std::io::{self, Read as _};
use std::os::unix::fs::{MetadataExt as _, OpenOptionsExt as _};
use std::path::Path;

use nix::libc::{O_NOFOLLOW, O_NONBLOCK};

use crate::{PUBLIC_KEY_BYTES, invalid_data};

#[cfg(target_os = "linux")]
pub(super) const DECLARATIVE_DIR: &str = "/etc/factorseal/sudo";
#[cfg(target_os = "macos")]
pub(super) const DECLARATIVE_DIR: &str = "/private/etc/factorseal/sudo";
#[cfg(all(
    target_os = "linux",
    any(feature = "pam-module", feature = "enrollment-service")
))]
pub(super) const ENROLLMENT_DIR: &str = "/var/lib/factorseal/sudo";
#[cfg(target_os = "macos")]
pub(super) const ENROLLMENT_DIR: &str = "/private/etc/factorseal/enrolled";
pub(super) type PublicKey = [u8; PUBLIC_KEY_BYTES];

fn key_path(dir: &Path, uid: u32) -> std::path::PathBuf {
    dir.join(format!("{uid}.pub"))
}

pub(super) fn check_directory(dir: &Path) -> io::Result<bool> {
    // Only root can change any component of the path between this check and
    // the open. Reject symlinks even if their targets happen to be safe.
    let ancestors: Vec<_> = dir.ancestors().collect();
    for ancestor in ancestors.into_iter().rev() {
        let metadata = match ancestor.symlink_metadata() {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(false),
            Err(error) => return Err(error),
        };
        if !metadata.is_dir() || metadata.uid() != 0 || metadata.mode() & 0o022 != 0 {
            return Err(io::Error::other("unsafe FactorSeal sudo key directory"));
        }
    }
    Ok(true)
}

pub(super) fn read(dir: &Path, uid: u32) -> io::Result<Option<PublicKey>> {
    if !check_directory(dir)? {
        return Ok(None);
    }
    let file = match OpenOptions::new()
        .read(true)
        .custom_flags(O_NOFOLLOW | O_NONBLOCK)
        .open(key_path(dir, uid))
    {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error),
    };
    let metadata = file.metadata()?;
    if !metadata.is_file() || metadata.uid() != 0 || metadata.mode() & 0o022 != 0 {
        return Err(io::Error::other("unsafe FactorSeal sudo key file"));
    }
    let mut bytes = Vec::new();
    file.take((2 * PUBLIC_KEY_BYTES + 2) as u64)
        .read_to_end(&mut bytes)?;
    if bytes.len() > 2 * PUBLIC_KEY_BYTES + 1 {
        return Err(io::Error::other("invalid FactorSeal sudo key size"));
    }
    let mut key = [0; PUBLIC_KEY_BYTES];
    hex::decode_to_slice(bytes.strip_suffix(b"\n").unwrap_or(&bytes), &mut key)
        .map_err(invalid_data)?;
    Ok(Some(key))
}

#[cfg(feature = "enrollment-service")]
pub(super) fn check_revocation(uid: u32, expected: &[u8; 32]) -> io::Result<()> {
    if read(Path::new(DECLARATIVE_DIR), uid)?.is_some() {
        return Err(io::Error::other(
            "The system manages this account’s sudo key.",
        ));
    }
    let current = read(Path::new(ENROLLMENT_DIR), uid)?;
    if current
        .as_ref()
        .map(|key| crate::key_fingerprint(key))
        .as_ref()
        != Some(expected)
    {
        return Err(io::Error::other(
            "The enrolled sudo key changed. Refresh Settings and try again.",
        ));
    }
    Ok(())
}

/// Caller holds the same lock as enrollment. Never remove a managed key or a
/// replacement that arrived while the administrator prompt was open.
#[cfg(feature = "enrollment-service")]
pub(super) fn revoke(uid: u32, expected: &[u8; 32]) -> io::Result<()> {
    check_revocation(uid, expected)?;
    let dir = Path::new(ENROLLMENT_DIR);
    std::fs::remove_file(key_path(dir, uid))?;
    std::fs::File::open(dir)?.sync_all()
}

#[cfg(feature = "enrollment-service")]
pub(super) fn write(dir: &Path, uid: u32, key: &PublicKey) -> io::Result<()> {
    use std::io::Write as _;

    if !check_directory(dir)? {
        return Err(io::Error::other(
            "FactorSeal sudo enrollment directory is missing",
        ));
    }
    let mut file = tempfile::NamedTempFile::new_in(dir)?;
    #[cfg(target_os = "macos")]
    {
        use std::os::unix::fs::PermissionsExt as _;
        file.as_file()
            .set_permissions(std::fs::Permissions::from_mode(0o644))?;
    }
    writeln!(file, "{}", hex::encode(key))?;
    file.as_file().sync_all()?;
    file.persist(key_path(dir, uid))?;
    std::fs::File::open(dir)?.sync_all()
}
