//! WebAuthn passkey request and response types for trusted vault hosts.

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use coset::iana;
use passkey_client::RpIdVerifier;
use passkey_crypto::aws_lc_rs::AwsLcRsBackend;
use passkey_types::{
    ctap2::{AuthenticatorData, Flags},
    webauthn::{ClientDataType, CollectedClientData},
};

use super::{VaultError, VaultResult};

pub(crate) const MAX_USER_HANDLE_BYTES: usize = 64;

pub(crate) struct RegistrationUser {
    pub handle: Vec<u8>,
    pub account: Option<String>,
    pub exclude: Vec<[u8; 32]>,
}

/// Whether the user permits classical passkey creation for this registration.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum Compatibility {
    #[default]
    PostQuantumOnly,
    AllowP384,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Algorithm {
    MlDsa44,
    MlDsa65,
    Es384,
    Esp384,
}

impl Algorithm {
    pub(crate) const fn cose(self) -> iana::Algorithm {
        match self {
            Self::MlDsa44 => iana::Algorithm::ML_DSA_44,
            Self::MlDsa65 => iana::Algorithm::ML_DSA_65,
            Self::Es384 => iana::Algorithm::ES384,
            Self::Esp384 => iana::Algorithm::ESP384,
        }
    }

    pub(crate) const fn id(self) -> i32 {
        self.cose() as i32
    }

    pub(crate) fn from_id(id: i32) -> Option<Self> {
        [Self::MlDsa44, Self::MlDsa65, Self::Es384, Self::Esp384]
            .into_iter()
            .find(|algorithm| algorithm.id() == id)
    }

    const fn post_quantum(self) -> bool {
        matches!(self, Self::MlDsa44 | Self::MlDsa65)
    }

    pub(crate) fn select(offered: &[i32], compatibility: Compatibility) -> Option<Self> {
        let algorithms = || offered.iter().copied().filter_map(Self::from_id);
        algorithms()
            .find(|algorithm| algorithm.post_quantum())
            .or_else(|| match compatibility {
                Compatibility::PostQuantumOnly => None,
                Compatibility::AllowP384 => algorithms().next(),
            })
    }
}

/// A single ceremony approved by the user after fresh local verification.
///
/// The trusted host supplies the browser-authenticated origin and calls the
/// constructor only after verification for this specific request. Reserve
/// this constructor for the trusted host's in-process approval path.
pub struct VerifiedRequest {
    pub(crate) origin: String,
    pub(crate) rp_id: String,
    challenge: String,
}

impl VerifiedRequest {
    /// Validate the context captured and approved by the trusted host.
    pub fn after_user_verification(
        origin: &str,
        rp_id: &str,
        challenge: &[u8],
    ) -> VaultResult<Self> {
        Self::validate_context(origin, rp_id, challenge)?;
        Ok(Self {
            origin: origin.to_owned(),
            rp_id: rp_id.to_owned(),
            challenge: URL_SAFE_NO_PAD.encode(challenge),
        })
    }

    pub(crate) fn validate_context(origin: &str, rp_id: &str, challenge: &[u8]) -> VaultResult<()> {
        let invalid = || VaultError::Protocol("invalid passkey request context".into());
        if origin.len() > 2048
            || !crate::passkey_validation::valid_rp_id(rp_id)
            || !(16..=1024).contains(&challenge.len())
        {
            return Err(invalid());
        }
        let url = url::Url::parse(origin).map_err(|_| invalid())?;
        if url.origin().ascii_serialization() != origin
            || !url
                .domain()
                .is_some_and(crate::passkey_validation::valid_rp_id)
        {
            return Err(invalid());
        }
        // The verifier enforces HTTPS, label boundaries and the public suffix list.
        // No fetcher means no network I/O or related-origin delegation.
        let verifier = RpIdVerifier::new(public_suffix::DEFAULT_PROVIDER, None::<()>);
        pollster::block_on(verifier.assert_domain(&url.into(), Some(rp_id)))
            .map_err(|_| invalid())?;
        Ok(())
    }

    pub(crate) fn client_data(&self, ty: ClientDataType) -> VaultResult<Vec<u8>> {
        serde_json::to_vec(&CollectedClientData {
            ty,
            challenge: self.challenge.clone(),
            origin: self.origin.clone(),
            cross_origin: Some(false),
            extra_data: (),
            unknown_keys: [].into(),
        })
        .map_err(|_| VaultError::Protocol("cannot encode passkey client data".into()))
    }

    pub(crate) fn authenticator_data(&self) -> AuthenticatorData {
        let mut data = AuthenticatorData::new(&self.rp_id, None, &AwsLcRsBackend);
        // set_flags adds to defaults that include BS. Only eligibility is known.
        data.flags = Flags::UP | Flags::UV | Flags::BE;
        data
    }
}

/// WebAuthn registration data returned after the credential is durable.
pub struct Registration {
    pub algorithm: i32,
    pub credential_id: [u8; 32],
    pub client_data_json: Vec<u8>,
    pub attestation_object: Vec<u8>,
    pub authenticator_data: Vec<u8>,
    pub public_key: Vec<u8>,
}

/// A site-bound WebAuthn assertion. The private key remains in the worker.
pub struct Assertion {
    pub credential_id: [u8; 32],
    pub client_data_json: Vec<u8>,
    pub authenticator_data: [u8; 37],
    pub signature: Vec<u8>,
    pub user_handle: Vec<u8>,
}
