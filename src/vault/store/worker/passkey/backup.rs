use crate::crypto;
use crate::personal::{
    PersonalSecret, PersonalSecretKind,
    passkey::{Passkey, PasskeyKey},
};
use crate::vault::passkey_backup::{PAGE_SIZE, backup_key};
use crate::vault::store::StorePage;
use crate::vault::{
    PasskeyBackupEntry, SecretAddress, SecretRead, VaultEntryImportStatus, WireSecret,
};

use super::{
    Algorithm, Provenance, StoreWorker, VaultError, VaultResult, find_passkey, has_passkey,
    record_parts, signing::p384_key,
};

impl StoreWorker {
    pub(in crate::vault::store::worker) async fn export_passkey_backup(
        &self,
        key: &WireSecret,
        cursor: Option<&str>,
    ) -> VaultResult<StorePage<PasskeyBackupEntry>> {
        let key = backup_key(key).map_err(|_| invalid_archive())?;
        let (document, _) = self.load_passkey_document().await?;
        let logins = document.personal_logins(|login| !login.passkeys.is_empty())?;
        let catalog = document.personal_replicas()?;
        let mut credentials: Vec<_> = logins
            .iter()
            .flat_map(|login| login.passkeys.iter().map(|passkey| (&login.id, passkey)))
            .map(|(login_id, passkey)| {
                let address = format!("{}/{}", passkey.rp_id, hex::encode(passkey.credential_id));
                (address, login_id, passkey)
            })
            .filter(|(address, _, _)| cursor.is_none_or(|cursor| address.as_str() > cursor))
            .collect();
        credentials.sort_unstable_by(|a, b| a.0.cmp(&b.0));
        if credentials
            .windows(2)
            .any(|entries| entries[0].0 == entries[1].0)
        {
            return Err(VaultError::Conflict);
        }

        let next_cursor =
            (credentials.len() > PAGE_SIZE).then(|| credentials[PAGE_SIZE - 1].0.clone());
        let mut items = Vec::new();
        for (_, login_id, passkey) in credentials.into_iter().take(PAGE_SIZE) {
            let record = &catalog
                .passkey_key(login_id, passkey)
                .ok_or_else(|| {
                    VaultError::Protocol("passkey key is unavailable for backup".into())
                })?
                .record;
            record_parts(record)?;
            let mut entry = PasskeyBackupEntry {
                login_id: login_id.clone(),
                rp_id: passkey.rp_id.clone(),
                credential_id: passkey.credential_id,
                account: passkey.account.clone(),
                nonce: [0; crypto::NONCE_BYTES],
                ciphertext: Vec::new(),
            };
            let encrypted = crypto::encrypt(key, &entry.associated_data(), record)
                .map_err(|_| VaultError::Crypto)?;
            entry.nonce = encrypted.nonce;
            entry.ciphertext = encrypted.ciphertext;
            entry.validate()?;
            items.push(entry);
        }
        Ok(StorePage { items, next_cursor })
    }

    pub(in crate::vault::store::worker) async fn restore_passkey_backup(
        &mut self,
        key: &WireSecret,
        entry: &PasskeyBackupEntry,
        validate_only: bool,
        provenance: &Provenance,
        now: u64,
    ) -> VaultResult<VaultEntryImportStatus> {
        // A malformed archive is caller input and must not seal the vault.
        entry.validate().map_err(|_| invalid_archive())?;
        let record = crypto::decrypt(
            crate::EncryptionAlgorithm::Aes256Gcm,
            backup_key(key).map_err(|_| invalid_archive())?,
            &entry.nonce,
            &entry.associated_data(),
            &entry.ciphertext,
        )
        .map_err(|_| invalid_archive())?;
        let (algorithm, secret, _) = record_parts(&record).map_err(|_| invalid_archive())?;
        if matches!(algorithm, Algorithm::Es384 | Algorithm::Esp384) {
            p384_key(secret).map_err(|_| invalid_archive())?;
        }
        let key = PasskeyKey {
            rp_id: entry.rp_id.clone(),
            credential_id: entry.credential_id,
            record: record.to_vec(),
        };
        let commitment = key.commitment(&entry.login_id);

        let (mut document, head) = self.load_passkey_document().await?;
        let logins = document.personal_logins(|login| {
            login.id == entry.login_id || has_passkey(login, &entry.rp_id, &entry.credential_id)
        })?;
        let existing = find_passkey(&logins, &entry.rp_id, &entry.credential_id)?;
        if let Some((login, existing)) = existing {
            if login.id != entry.login_id || existing.commitment != commitment {
                return Err(VaultError::Conflict);
            }
            if document
                .personal_replicas()?
                .passkey_key(&login.id, existing)
                .is_some()
            {
                return Ok(VaultEntryImportStatus::KeptExisting);
            }
        }
        let address = SecretAddress::new(&entry.login_id, None)?;
        let mut login = match document.get(&address, now)? {
            SecretRead::Value(value) => {
                let login = PersonalSecret::decode_current(&value)
                    .map_err(|_| VaultError::InvalidData("invalid personal login".into()))?;
                if login.kind != PersonalSecretKind::Login {
                    return Err(VaultError::Conflict);
                }
                login
            }
            SecretRead::Missing if validate_only => return Ok(VaultEntryImportStatus::Added),
            SecretRead::Missing => {
                return Err(VaultError::Protocol(
                    "passkey backup login could not be found".into(),
                ));
            }
            SecretRead::Conflict | SecretRead::Expired => return Err(VaultError::Conflict),
        };
        if !validate_only {
            if existing.is_none() {
                login.passkeys.push(Passkey {
                    rp_id: entry.rp_id.clone(),
                    credential_id: entry.credential_id,
                    account: entry.account.clone(),
                    commitment,
                });
            }
            self.commit_passkey_login(&mut document, head, &login, key, provenance, now)
                .await?;
        }
        Ok(VaultEntryImportStatus::Added)
    }
}

fn invalid_archive() -> VaultError {
    VaultError::Protocol("invalid passkey backup record".into())
}
