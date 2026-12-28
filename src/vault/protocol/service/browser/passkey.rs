use crate::browser::Command;
use crate::browser::passkey::{Ceremony, PasskeyApproval, PasskeyRequest, decode, ids};
use crate::vault::passkey::RegistrationUser;
use crate::vault::signature;

use super::{
    Action, BrowserState, Duration, Instant, Provenance, Signed, VaultResult, VaultStore,
    WorkerReply, denied, paired, random_id,
};

pub(super) struct Pending {
    pub(super) key: String,
    pub(super) expires: Instant,
    session: String,
    sequence: u32,
    origin: String,
    request: PasskeyRequest,
    credential_ids: Vec<[u8; 32]>,
}

impl BrowserState {
    pub(super) fn review_passkey(
        &mut self,
        store: &VaultStore,
        signed: &Signed,
        command: Command,
    ) -> VaultResult<WorkerReply> {
        let Action::Passkey {
            origin, request, ..
        } = command.action
        else {
            return Err(denied());
        };
        let accounts = match &request.ceremony {
            Ceremony::Create { .. } if request.registration_algorithm(true).is_some() => vec![],
            Ceremony::Create { .. } => return Ok(WorkerReply::UseNative),
            Ceremony::Get { allow } => {
                let allowed = allow.as_deref().map(ids).transpose()?;
                let accounts = store.passkey_accounts(request.rp_id.clone(), allowed)?;
                if accounts.is_empty() {
                    return Ok(WorkerReply::UseNative);
                }
                accounts
            }
        };
        let ticket = random_id()?;
        self.passkeys
            .retain(|_, previous| previous.key != signed.key);
        self.passkeys.insert(
            ticket.clone(),
            Pending {
                key: signed.key.clone(),
                expires: Instant::now() + Duration::from_mins(5),
                session: command.session,
                sequence: command.sequence,
                origin,
                request,
                credential_ids: accounts
                    .iter()
                    .map(|account| account.credential_id)
                    .collect(),
            },
        );
        Ok(WorkerReply::PasskeyReview { ticket, accounts })
    }

    pub(super) fn finish_passkey(
        &mut self,
        store: &VaultStore,
        approval: &PasskeyApproval,
        proof: &[u8],
        confirmation: &Signed,
        provenance: &Provenance,
        now: u64,
    ) -> VaultResult<WorkerReply> {
        let pending = self.passkeys.remove(&approval.ticket).ok_or_else(denied)?;
        paired(store, &pending.key, now)?;
        let command = confirmation.verify()?;
        if confirmation.key != pending.key
            || command.session != pending.session
            || command.sequence <= pending.sequence
            || !matches!(command.action, Action::Confirm { nonce } if nonce == approval.ticket)
        {
            return Err(denied());
        }
        signature::verify(
            store.device().public_signing_key(),
            &approval.signing_payload()?,
            proof,
        )?;
        let request = pending.request.verified(&pending.origin)?;
        let credential = match (&pending.request.ceremony, approval.credential_id) {
            (
                Ceremony::Create {
                    user_handle,
                    account,
                    exclude,
                    ..
                },
                None,
            ) => {
                let algorithm = pending
                    .request
                    .registration_algorithm(approval.allow_p384)
                    .ok_or_else(denied)?;
                let user = RegistrationUser {
                    handle: decode(user_handle, 64)?,
                    account: Some(account.clone()),
                    exclude: ids(exclude)?,
                };
                let Some(registration) =
                    store.register_passkey(request, algorithm, user, provenance.clone(), now)?
                else {
                    return Ok(WorkerReply::PasskeyExcluded);
                };
                registration.into()
            }
            (Ceremony::Get { .. }, Some(id))
                if !approval.allow_p384 && pending.credential_ids.contains(&id) =>
            {
                store.assert_passkey(request, id)?.into()
            }
            _ => return Err(denied()),
        };
        Ok(WorkerReply::Passkey { credential })
    }
}
