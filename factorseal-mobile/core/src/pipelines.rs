//! Keeps the compiled graphics pipelines in a file between starts.
//!
//! Compiling them takes about a second on a phone. The file holds a checksum
//! and the data of the driver, which never contains anything from the vault.

use sha2::{Digest, Sha256};
use std::{fs, path::Path};

const CHECKSUM: usize = 32;

/// Takes the data out of the file. It returns with the next save, so data that
/// crashes the driver is used only once.
pub fn load(file: &Path) -> Option<Vec<u8>> {
    let mut data = fs::read(file).ok()?;
    fs::remove_file(file).ok()?;
    let checksum: [u8; CHECKSUM] = data.get(..CHECKSUM)?.try_into().ok()?;
    data.drain(..CHECKSUM);
    (Sha256::digest(&data)[..] == checksum).then_some(data)
}

/// The next start compiles the pipelines again if this fails.
pub fn save(file: &Path, data: &[u8]) {
    let partial = file.with_extension("partial");
    let content = [Sha256::digest(data).as_slice(), data].concat();
    if fs::write(&partial, content).is_ok() {
        let _ = fs::rename(&partial, file);
    }
}

#[cfg(test)]
mod tests {
    use super::{load, save};
    use std::fs;

    #[test]
    fn data_is_used_once_until_it_is_saved_again() {
        let directory = tempfile::tempdir().unwrap();
        let file = directory.path().join("pipelines");
        assert_eq!(load(&file), None);
        save(&file, b"compiled");
        assert_eq!(load(&file).as_deref(), Some(&b"compiled"[..]));
        assert_eq!(load(&file), None);
    }

    #[test]
    fn damaged_data_never_reaches_the_driver() {
        let directory = tempfile::tempdir().unwrap();
        let file = directory.path().join("pipelines");
        save(&file, b"compiled");
        let intact = fs::read(&file).unwrap();
        for length in [0, 31, 32, intact.len() - 1] {
            fs::write(&file, &intact[..length]).unwrap();
            assert_eq!(load(&file), None);
        }
        let mut changed = intact;
        *changed.last_mut().unwrap() ^= 1;
        fs::write(&file, changed).unwrap();
        assert_eq!(load(&file), None);
    }
}
