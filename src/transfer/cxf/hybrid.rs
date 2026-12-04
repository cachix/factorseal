//! Native age post-quantum keys and bounded key-file loading.

use std::{collections::HashSet, path::Path, str::FromStr};

use age::pq;
use age_core::format::{FileKey, Stanza};
use anyhow::{Context as _, bail};
use zeroize::Zeroizing;

const MAX_KEY_FILE_BYTES: u64 = 64 * 1024;

/// A standard age `age1pq1…` hybrid post-quantum public key.
pub struct HybridRecipient(pq::Recipient);

/// A standard age `AGE-SECRET-KEY-PQ-1…` private identity.
pub struct HybridIdentity(pq::Identity);

fn parse_hybrid_key<T: FromStr<Err = &'static str>>(
    value: &str,
    uppercase: bool,
) -> Result<T, &'static str> {
    if value.len() > 2048 {
        return Err("age key is too long");
    }
    // Older Factorseal versions accepted either uniform Bech32 case. Age
    // expects lowercase recipients and uppercase identities.
    let has_uppercase = value.bytes().any(|byte| byte.is_ascii_uppercase());
    if has_uppercase && value.bytes().any(|byte| byte.is_ascii_lowercase()) {
        return Err("invalid mixed-case age key encoding");
    }
    if uppercase == has_uppercase {
        return value.parse();
    }
    let canonical = Zeroizing::new(if uppercase {
        value.to_ascii_uppercase()
    } else {
        value.to_ascii_lowercase()
    });
    canonical.parse()
}

impl FromStr for HybridRecipient {
    type Err = &'static str;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        parse_hybrid_key(value, false).map(Self)
    }
}

impl FromStr for HybridIdentity {
    type Err = &'static str;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        parse_hybrid_key(value, true).map(Self)
    }
}

/// Read exactly one public hybrid recipient, allowing age comments and blank lines.
pub fn read_recipient_file(path: &Path) -> anyhow::Result<HybridRecipient> {
    let bytes = crate::security::read_regular_file(path, MAX_KEY_FILE_BYTES)
        .context("cannot read age recipient file")?;
    parse_key_file(&bytes)
}

/// Read exactly one unencrypted hybrid identity from a private regular file.
/// Encrypted identity files and plugin identities are not supported.
pub fn read_identity_file(path: &Path) -> anyhow::Result<HybridIdentity> {
    let bytes = crate::security::read_private_file(path, MAX_KEY_FILE_BYTES)
        .context("cannot read private age identity file")?;
    parse_key_file(&bytes)
}

pub fn parse_key_file<T: FromStr<Err = &'static str>>(bytes: &[u8]) -> anyhow::Result<T> {
    let text = std::str::from_utf8(bytes).context("age key file must be UTF-8")?;
    let mut lines = text
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'));
    let key = lines.next().context("age key file contains no key")?;
    if lines.next().is_some() {
        bail!("age key file must contain exactly one hybrid key");
    }
    key.parse().map_err(anyhow::Error::msg)
}

impl age::Recipient for HybridRecipient {
    fn wrap_file_key(
        &self,
        file_key: &FileKey,
    ) -> Result<(Vec<Stanza>, HashSet<String>), age::EncryptError> {
        age::Recipient::wrap_file_key(&self.0, file_key)
    }
}

impl age::Identity for HybridIdentity {
    fn unwrap_stanza(&self, stanza: &Stanza) -> Option<Result<FileKey, age::DecryptError>> {
        age::Identity::unwrap_stanza(&self.0, stanza)
    }
}
