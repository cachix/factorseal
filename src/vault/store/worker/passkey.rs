use ciborium::value::Value;
use coset::CoseKey;
use passkey_types::{
    ctap2::{Aaguid, AttestedCredentialData, make_credential},
    webauthn::ClientDataType,
};
use sha2::{Digest, Sha256};

use crate::browser::passkey::PasskeyAccount;
use crate::personal::{
    PERSONAL_SECRET_NAMESPACE as NAMESPACE, PersonalFieldType, PersonalSecret,
    passkey::{Passkey, PasskeyKey},
};
use crate::security::LockedBytes;
use crate::vault::passkey::{
    Algorithm, Assertion, MAX_USER_HANDLE_BYTES, Registration, RegistrationUser, VerifiedRequest,
};
use crate::vault::{DocumentKind, Provenance, SecretDocument, VaultError, VaultResult};

use super::{DocumentHead, StoreWorker};
mod backup;
mod signing;
use signing::key_len;

const SCOPE: DocumentKind = DocumentKind::LocalKeyring;
const ALGORITHM_BYTES: usize = size_of::<i32>();

impl StoreWorker {
    pub(super) async fn register_passkey(
        &mut self,
        request: &VerifiedRequest,
        algorithm: Algorithm,
        user: &RegistrationUser,
        provenance: &Provenance,
        now: u64,
    ) -> VaultResult<Option<Registration>> {
        let (mut document, head) = self.load_passkey_document().await?;
        let mut credential_id = [0; 32];
        getrandom::fill(&mut credential_id)?;
        let mut logins = document.personal_logins(|login| {
            matching_account(login, request, user.account.as_deref())
                || login.passkeys.iter().any(|passkey| {
                    passkey.rp_id == request.rp_id
                        && (user.exclude.contains(&passkey.credential_id)
                            || passkey.credential_id == credential_id)
                })
        })?;
        if logins
            .iter()
            .flat_map(|login| &login.passkeys)
            .any(|passkey| {
                passkey.rp_id == request.rp_id && user.exclude.contains(&passkey.credential_id)
            })
        {
            return Ok(None);
        }

        if find_passkey(&logins, &request.rp_id, &credential_id)?.is_some() {
            return Err(VaultError::Conflict);
        }

        // The signing record contains the algorithm, fixed-size secret and user handle.
        let mut record =
            LockedBytes::zeroed(ALGORITHM_BYTES + key_len(algorithm) + user.handle.len())?;
        let (code, key_and_handle) = record.split_at_mut(ALGORITHM_BYTES);
        code.copy_from_slice(&algorithm.id().to_be_bytes());
        let (secret, handle) = key_and_handle.split_at_mut(key_len(algorithm));
        let (cose_key, public_key) = signing::generate(algorithm, secret)?;
        handle.copy_from_slice(&user.handle);

        let client_data_json = request.client_data(ClientDataType::Create)?;
        let (attestation_object, authenticator_data) =
            attestation(request, &credential_id, cose_key)?;

        let mut login = matching_login(&mut logins, request, user.account.as_deref())
            .unwrap_or_else(|| {
                PersonalSecret::login(
                    request.rp_id.clone(),
                    &request.origin,
                    user.account.as_deref().unwrap_or_default(),
                )
            });
        let key = PasskeyKey {
            rp_id: request.rp_id.clone(),
            credential_id,
            record: record.to_vec(),
        };
        login.passkeys.push(Passkey {
            rp_id: request.rp_id.clone(),
            credential_id,
            account: user.account.clone(),
            commitment: key.commitment(&login.id),
        });
        self.commit_passkey_login(&mut document, head, &login, key, provenance, now)
            .await?;
        Ok(Some(Registration {
            algorithm: algorithm.id(),
            credential_id,
            client_data_json,
            attestation_object,
            authenticator_data,
            public_key,
        }))
    }

    async fn load_passkey_document(&self) -> VaultResult<(SecretDocument, Option<DocumentHead>)> {
        match self
            .load_document(self.document_id(SCOPE, NAMESPACE), SCOPE, Some(NAMESPACE))
            .await?
        {
            Some(loaded) => Ok((loaded.document, Some(loaded.head))),
            None => Ok((
                SecretDocument::new(self.device.actor_id(), SCOPE, NAMESPACE)?,
                None,
            )),
        }
    }

    async fn commit_passkey_login(
        &mut self,
        document: &mut SecretDocument,
        head: Option<DocumentHead>,
        login: &PersonalSecret,
        key: PasskeyKey,
        provenance: &Provenance,
        now: u64,
    ) -> VaultResult<()> {
        let context = self.context(provenance, now);
        let mutation = document.store_passkey_login(login, key, &context)?;
        self.commit_mutation(
            self.document_id(SCOPE, NAMESPACE),
            SCOPE,
            head,
            mutation,
            &context,
        )
        .await
    }

    pub(super) async fn passkey_accounts(
        &mut self,
        rp_id: &str,
        allow: Option<&[[u8; 32]]>,
    ) -> VaultResult<Vec<PasskeyAccount>> {
        if allow.is_some_and(<[_]>::is_empty) {
            return Ok(vec![]);
        }
        let (document, _) = self.load_passkey_document().await?;
        let allowed = |passkey: &Passkey| {
            passkey.rp_id == rp_id && allow.is_none_or(|ids| ids.contains(&passkey.credential_id))
        };
        let logins = document
            .personal_logins(|login| !login.archived && login.passkeys.iter().any(allowed))?;
        let catalog = document.personal_replicas()?;
        let mut accounts = Vec::new();
        for (_, passkey) in logins
            .iter()
            .flat_map(|login| login.passkeys.iter().map(move |passkey| (login, passkey)))
            .filter(|(login, passkey)| {
                allowed(passkey) && catalog.passkey_key(&login.id, passkey).is_some()
            })
        {
            if accounts
                .iter()
                .any(|account: &PasskeyAccount| account.credential_id == passkey.credential_id)
            {
                return Err(VaultError::Conflict);
            }
            if accounts.len() == 32 {
                return Err(VaultError::Protocol("too many passkeys for site".into()));
            }
            accounts.push(PasskeyAccount {
                credential_id: passkey.credential_id,
                account: passkey.account.clone().unwrap_or_default(),
            });
        }
        accounts.sort_by(|a, b| (&a.account, a.credential_id).cmp(&(&b.account, b.credential_id)));
        Ok(accounts)
    }

    pub(super) async fn assert_passkey(
        &mut self,
        request: &VerifiedRequest,
        credential_id: [u8; 32],
    ) -> VaultResult<Assertion> {
        let (document, _) = self.load_passkey_document().await?;
        let logins =
            document.personal_logins(|login| has_passkey(login, &request.rp_id, &credential_id))?;
        let (login, passkey) = find_passkey(&logins, &request.rp_id, &credential_id)?
            .filter(|(login, _)| !login.archived)
            .ok_or(VaultError::AuthorizationRequired)?;
        let catalog = document.personal_replicas()?;
        let key = catalog
            .passkey_key(&login.id, passkey)
            .ok_or(VaultError::AuthorizationRequired)?;
        let record = LockedBytes::from_slice(&key.record)?;
        drop(catalog);
        drop(logins);
        drop(document);
        let (algorithm, secret, user_handle) = record_parts(&record)?;

        let client_data_json = request.client_data(ClientDataType::Get)?;
        let authenticator_data: [u8; 37] = request
            .authenticator_data()
            .to_vec()
            .try_into()
            .map_err(|_| VaultError::Crypto)?;
        let mut message = [0; 69];
        message[..37].copy_from_slice(&authenticator_data);
        message[37..].copy_from_slice(&Sha256::digest(&client_data_json));
        let signature = signing::sign(algorithm, secret, &message)?;
        Ok(Assertion {
            credential_id,
            client_data_json,
            authenticator_data,
            signature,
            user_handle: user_handle.to_vec(),
        })
    }
}

fn matching_login(
    logins: &mut Vec<PersonalSecret>,
    request: &VerifiedRequest,
    account: Option<&str>,
) -> Option<PersonalSecret> {
    let mut matches = logins
        .iter()
        .enumerate()
        .filter(|(_, login)| matching_account(login, request, account));
    let (index, _) = matches.next()?;
    if matches.next().is_some() {
        return None;
    }
    Some(logins.swap_remove(index))
}

fn matching_account(
    login: &PersonalSecret,
    request: &VerifiedRequest,
    account: Option<&str>,
) -> bool {
    !login.archived
        && account.is_some_and(|account| login.username() == Some(account))
        && login
            .sections
            .iter()
            .flat_map(|section| &section.fields)
            .any(|field| {
                field.field_type == PersonalFieldType::Url
                    && !field.concealed
                    && field.text().is_some_and(|site| {
                        crate::browser::origin(site).is_ok_and(|origin| origin == request.origin)
                    })
            })
}

fn has_passkey(login: &PersonalSecret, rp_id: &str, credential_id: &[u8; 32]) -> bool {
    login
        .passkeys
        .iter()
        .any(|passkey| passkey.rp_id == rp_id && passkey.credential_id == *credential_id)
}

fn find_passkey<'a>(
    logins: &'a [PersonalSecret],
    rp_id: &str,
    id: &[u8; 32],
) -> VaultResult<Option<(&'a PersonalSecret, &'a Passkey)>> {
    let mut matches = logins.iter().flat_map(|login| {
        login.passkeys.iter().filter_map(move |passkey| {
            (passkey.rp_id == rp_id && passkey.credential_id == *id).then_some((login, passkey))
        })
    });
    let found = matches.next();
    if matches.next().is_some() {
        return Err(VaultError::Conflict);
    }
    Ok(found)
}

fn record_parts(record: &[u8]) -> VaultResult<(Algorithm, &[u8], &[u8])> {
    let invalid = || VaultError::InvalidData("invalid passkey record".into());
    let (code, key_and_handle) = record
        .split_first_chunk::<ALGORITHM_BYTES>()
        .ok_or_else(invalid)?;
    let algorithm = Algorithm::from_id(i32::from_be_bytes(*code)).ok_or_else(invalid)?;
    let (secret, handle) = key_and_handle
        .split_at_checked(key_len(algorithm))
        .ok_or_else(invalid)?;
    if handle.is_empty() || handle.len() > MAX_USER_HANDLE_BYTES {
        return Err(invalid());
    }
    Ok((algorithm, secret, handle))
}

fn attestation(
    request: &VerifiedRequest,
    credential_id: &[u8; 32],
    public_key: CoseKey,
) -> VaultResult<(Vec<u8>, Vec<u8>)> {
    let attested =
        AttestedCredentialData::new(Aaguid::new_empty(), credential_id.to_vec(), public_key)
            .map_err(|_| VaultError::Crypto)?;
    let response = make_credential::Response {
        fmt: "none".into(),
        auth_data: request
            .authenticator_data()
            .set_attested_credential_data(attested),
        att_stmt: Value::Map(Vec::new()),
        ep_att: None,
        large_blob_key: None,
        unsigned_extension_outputs: None,
    };
    Ok((
        response.as_webauthn_bytes().into(),
        response.auth_data.to_vec(),
    ))
}
