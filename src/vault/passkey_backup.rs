use crate::passkey_validation::{valid_account, valid_rp_id};
use serde::{Deserialize, Serialize};

use super::{VaultError, VaultResult, WireSecret};

#[cfg(feature = "browser")]
pub(crate) const PAGE_SIZE: usize = 64;

const NONCE_BYTES: usize = crate::algorithm::AES_GCM_NONCE_BYTES;
const TAG_BYTES: usize = 16;
const MIN_CIPHERTEXT_BYTES: usize = 4 + 32 + 1 + TAG_BYTES;
const MAX_CIPHERTEXT_BYTES: usize = 4 + 48 + 64 + TAG_BYTES;

/// One passkey encrypted by the vault worker for a portable archive.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PasskeyBackupEntry {
    pub(crate) login_id: String,
    pub(crate) rp_id: String,
    pub(crate) credential_id: [u8; 32],
    pub(crate) account: Option<String>,
    pub(crate) nonce: [u8; NONCE_BYTES],
    pub(crate) ciphertext: Vec<u8>,
}

impl PasskeyBackupEntry {
    pub(crate) fn address_key(&self) -> String {
        format!("{}/{}", self.rp_id, hex::encode(self.credential_id))
    }

    pub(crate) fn validate(&self) -> VaultResult<()> {
        if self.login_id.is_empty()
            || self.login_id.len() > 1024
            || self.login_id.chars().any(char::is_control)
            || !valid_rp_id(&self.rp_id)
            || self
                .account
                .as_deref()
                .is_some_and(|label| !valid_account(label))
            || !(MIN_CIPHERTEXT_BYTES..=MAX_CIPHERTEXT_BYTES).contains(&self.ciphertext.len())
        {
            return Err(invalid());
        }
        Ok(())
    }

    #[cfg(feature = "browser")]
    pub(crate) fn associated_data(&self) -> Vec<u8> {
        let mut data = b"factorseal/passkey-backup/v3-login\0".to_vec();
        data.extend_from_slice(self.login_id.as_bytes());
        data.push(0);
        data.extend_from_slice(self.rp_id.as_bytes());
        data.push(0);
        data.extend_from_slice(&self.credential_id);
        if let Some(account) = &self.account {
            data.extend_from_slice(account.as_bytes());
        }
        data
    }
}

#[cfg(all(feature = "key-protection", feature = "vault-client"))]
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct PasskeyBackup {
    // The outer archive protects this key. Raw passkey records stay on the
    // vault worker during export and restore.
    pub(crate) key: WireSecret,
    pub(crate) entries: Vec<PasskeyBackupEntry>,
}

#[cfg(all(feature = "key-protection", feature = "vault-client"))]
impl PasskeyBackup {
    pub(crate) fn validate(&self) -> VaultResult<()> {
        backup_key(&self.key)?;
        let mut previous = None;
        if self.entries.is_empty() {
            return Err(invalid());
        }
        for entry in &self.entries {
            entry.validate()?;
            let address = entry.address_key();
            if previous
                .as_ref()
                .is_some_and(|previous| previous >= &address)
            {
                return Err(invalid());
            }
            previous = Some(address);
        }
        Ok(())
    }
}

pub(crate) fn backup_key(key: &WireSecret) -> VaultResult<&[u8; 32]> {
    key.expose().try_into().map_err(|_| invalid())
}

#[cfg(feature = "browser")]
pub(crate) fn validate_cursor(cursor: &str) -> VaultResult<()> {
    let (rp_id, id) = cursor.split_once('/').ok_or_else(invalid)?;
    if !valid_rp_id(rp_id)
        || id.len() != 64
        || !id
            .bytes()
            .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
    {
        return Err(invalid());
    }
    Ok(())
}

fn invalid() -> VaultError {
    VaultError::InvalidData("invalid passkey backup record".into())
}
