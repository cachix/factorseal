use std::cell::Cell;
use std::time::Instant;

use crate::vault::passkey::{
    Algorithm, Assertion, Compatibility, MAX_USER_HANDLE_BYTES, Registration, RegistrationUser,
    VerifiedRequest,
};
use crate::vault::{CallerIdentity, Provenance, VaultError, VaultResult};

use super::{RequestTime, VaultService, require_live_manager};

impl VaultService {
    /// Create a discoverable passkey with none attestation. ML-DSA takes
    /// priority over the explicitly enabled P-384 fallback, preserving the
    /// site's order within each group.
    ///
    /// The authenticated in-process host passes the verified ceremony and
    /// the algorithms from the site's public-key descriptors. It must handle
    /// any additional site options before invoking this narrow worker method.
    pub fn register_passkey(
        &self,
        caller: &CallerIdentity,
        request: VerifiedRequest,
        user_handle: &[u8],
        offered_algorithms: &[i32],
        compatibility: Compatibility,
        now: u64,
    ) -> VaultResult<Registration> {
        if user_handle.is_empty() || user_handle.len() > MAX_USER_HANDLE_BYTES {
            return Err(VaultError::Protocol("invalid passkey user handle".into()));
        }
        let algorithm = Algorithm::select(offered_algorithms, compatibility)
            .ok_or_else(|| VaultError::Protocol("no supported passkey algorithm".into()))?;
        self.with_passkey_manager(caller, now, |store, now| {
            store
                .register_passkey(
                    request,
                    algorithm,
                    RegistrationUser {
                        handle: user_handle.to_vec(),
                        account: None,
                        exclude: vec![],
                    },
                    Provenance::caller(caller, None),
                    now,
                )?
                .ok_or(VaultError::Conflict)
        })
    }

    /// Sign a fresh assertion for the credential selected by the trusted
    /// host. The worker repeats the RP check by looking up the scoped ID.
    pub fn assert_passkey(
        &self,
        caller: &CallerIdentity,
        request: VerifiedRequest,
        credential_id: [u8; 32],
        now: u64,
    ) -> VaultResult<Assertion> {
        self.with_passkey_manager(caller, now, |store, _| {
            store.assert_passkey(request, credential_id)
        })
    }

    fn with_passkey_manager<T>(
        &self,
        caller: &CallerIdentity,
        now: u64,
        operation: impl FnOnce(&crate::vault::VaultStore, u64) -> VaultResult<T>,
    ) -> VaultResult<T> {
        caller.validate()?;
        let clock = RequestTime::new(now, Instant::now());
        let mut state = self.state.lock_live(clock.sample().1)?;
        let valid_until = Cell::new(None);
        require_live_manager(&state, caller, clock, &valid_until)?;
        let result = operation(state.store(), clock.wall())?;
        clock.check(valid_until.get())?;
        let (now, monotonic_now) = clock.sample();
        state.touch(now, monotonic_now)?;
        Ok(result)
    }
}

#[cfg(all(test, feature = "hardware"))]
mod tests;
