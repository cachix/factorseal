use crate::passkey_validation::{valid_account, valid_rp_id};
use serde::{Deserialize, Serialize};
#[cfg(feature = "vault-store")]
use sha2::{Digest as _, Sha256};
use zeroize::Zeroize as _;

/// A WebAuthn credential reference retained in the login's revision history.
#[derive(Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Passkey {
    pub rp_id: String,
    pub credential_id: [u8; 32],
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub account: Option<String>,
    pub commitment: [u8; 32],
}

impl Passkey {
    pub(super) fn valid(&self) -> bool {
        valid_rp_id(&self.rp_id) && self.account.as_deref().is_none_or(valid_account)
    }
}

impl Drop for Passkey {
    fn drop(&mut self) {
        self.account.zeroize();
    }
}

/// Key material stored beside the live replica, outside its Automerge changes.
#[cfg(feature = "vault-store")]
#[derive(Clone, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct PasskeyKey {
    pub rp_id: String,
    pub credential_id: [u8; 32],
    pub record: Vec<u8>,
}

#[cfg(feature = "vault-store")]
impl PasskeyKey {
    pub(crate) fn commitment(&self, login_id: &str) -> [u8; 32] {
        let mut hash = Sha256::new();
        hash.update(b"factorseal/passkey-key/v1\0");
        hash.update(login_id);
        hash.update(b"\0");
        hash.update(&self.rp_id);
        hash.update(b"\0");
        hash.update(self.credential_id);
        hash.update(&self.record);
        hash.finalize().into()
    }

    pub(crate) fn matches(&self, login_id: &str, passkey: &Passkey) -> bool {
        self.rp_id == passkey.rp_id
            && self.credential_id == passkey.credential_id
            && self.commitment(login_id) == passkey.commitment
    }

    pub(crate) fn valid(&self) -> bool {
        valid_rp_id(&self.rp_id) && valid_record(&self.record)
    }
}

#[cfg(feature = "vault-store")]
impl std::fmt::Debug for PasskeyKey {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("PasskeyKey([REDACTED])")
    }
}

#[cfg(feature = "vault-store")]
impl Drop for PasskeyKey {
    fn drop(&mut self) {
        self.record.zeroize();
    }
}

// The record holds the COSE algorithm, the fixed-size key, then the user handle.
#[cfg(feature = "vault-store")]
fn valid_record(record: &[u8]) -> bool {
    let Some((code, key_and_handle)) = record.split_first_chunk::<4>() else {
        return false;
    };
    let key_len = match i32::from_be_bytes(*code) {
        -48 | -49 => 32,
        -35 | -51 => 48,
        _ => return false,
    };
    (key_len + 1..=key_len + 64).contains(&key_and_handle.len())
}
