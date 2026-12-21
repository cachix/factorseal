use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use serde::{Deserialize, Serialize};

use crate::vault::passkey::{Algorithm, Assertion, Compatibility, Registration, VerifiedRequest};
use crate::{VaultError, VaultResult};

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum Ceremony {
    Create {
        user_handle: String,
        account: String,
        algorithms: Vec<i32>,
        exclude: Vec<String>,
    },
    Get {
        allow: Option<Vec<String>>,
    },
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PasskeyRequest {
    pub rp_id: String,
    pub challenge: String,
    pub ceremony: Ceremony,
}

impl PasskeyRequest {
    pub(super) fn validate(&self, origin: &str) -> VaultResult<()> {
        VerifiedRequest::validate_context(origin, &self.rp_id, &decode(&self.challenge, 1024)?)?;
        match &self.ceremony {
            Ceremony::Create {
                user_handle,
                account,
                algorithms,
                exclude,
            } if !decode(user_handle, 64)?.is_empty()
                && crate::passkey_validation::valid_account(account)
                && (1..=64).contains(&algorithms.len()) =>
            {
                ids(exclude)?;
            }
            Ceremony::Get { allow } => {
                if let Some(allow) = allow {
                    ids(allow)?;
                }
            }
            Ceremony::Create { .. } => return Err(super::invalid()),
        }
        Ok(())
    }

    pub(crate) fn verified(&self, origin: &str) -> VaultResult<VerifiedRequest> {
        VerifiedRequest::after_user_verification(
            origin,
            &self.rp_id,
            &decode(&self.challenge, 1024)?,
        )
    }

    pub(crate) fn registration_algorithm(&self, allow_p384: bool) -> Option<Algorithm> {
        let Ceremony::Create { algorithms, .. } = &self.ceremony else {
            return None;
        };
        let compatibility = if allow_p384 {
            Compatibility::AllowP384
        } else {
            Compatibility::PostQuantumOnly
        };
        Algorithm::select(algorithms, compatibility)
    }
}

pub(crate) fn decode(value: &str, max_bytes: usize) -> VaultResult<Vec<u8>> {
    if value.len() > (max_bytes * 4).div_ceil(3) {
        return Err(super::invalid());
    }
    let bytes = URL_SAFE_NO_PAD
        .decode(value)
        .map_err(|_| super::invalid())?;
    if bytes.len() > max_bytes || URL_SAFE_NO_PAD.encode(&bytes) != value {
        return Err(super::invalid());
    }
    Ok(bytes)
}

pub(crate) fn ids(values: &[String]) -> VaultResult<Vec<[u8; 32]>> {
    if values.len() > 64 {
        return Err(super::invalid());
    }
    values
        .iter()
        .map(|value| decode(value, 32)?.try_into().map_err(|_| super::invalid()))
        .collect()
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PasskeyAccount {
    pub credential_id: [u8; 32],
    pub account: String,
}

/// Bound to the worker-issued ticket and the exact operation approved in Desktop.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PasskeyApproval {
    pub ticket: String,
    pub credential_id: Option<[u8; 32]>,
    pub allow_p384: bool,
}

impl PasskeyApproval {
    pub(crate) fn signing_payload(&self) -> VaultResult<Vec<u8>> {
        let ticket = hex::decode(&self.ticket).map_err(|_| VaultError::AuthorizationRequired)?;
        let ticket: [u8; 32] = ticket
            .try_into()
            .map_err(|_| VaultError::AuthorizationRequired)?;
        let mut payload = b"factorseal/passkey-approval/v1\0".to_vec();
        payload.extend_from_slice(&ticket);
        payload.push(self.allow_p384.into());
        payload.push(self.credential_id.is_some().into());
        payload.extend_from_slice(&self.credential_id.unwrap_or_default());
        Ok(payload)
    }
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum PasskeyCredential {
    Create {
        id: String,
        client_data_json: String,
        attestation_object: String,
        authenticator_data: String,
        algorithm: i32,
        public_key: String,
    },
    Get {
        id: String,
        client_data_json: String,
        authenticator_data: String,
        signature: String,
        user_handle: String,
    },
}

impl From<Registration> for PasskeyCredential {
    fn from(value: Registration) -> Self {
        Self::Create {
            id: URL_SAFE_NO_PAD.encode(value.credential_id),
            client_data_json: URL_SAFE_NO_PAD.encode(value.client_data_json),
            attestation_object: URL_SAFE_NO_PAD.encode(value.attestation_object),
            authenticator_data: URL_SAFE_NO_PAD.encode(value.authenticator_data),
            algorithm: value.algorithm,
            public_key: URL_SAFE_NO_PAD.encode(value.public_key),
        }
    }
}

impl From<Assertion> for PasskeyCredential {
    fn from(value: Assertion) -> Self {
        Self::Get {
            id: URL_SAFE_NO_PAD.encode(value.credential_id),
            client_data_json: URL_SAFE_NO_PAD.encode(value.client_data_json),
            authenticator_data: URL_SAFE_NO_PAD.encode(value.authenticator_data),
            signature: URL_SAFE_NO_PAD.encode(value.signature),
            user_handle: URL_SAFE_NO_PAD.encode(value.user_handle),
        }
    }
}
