use std::path::Path;

use p384::ecdsa::signature::Verifier as _;
use p384::pkcs8::DecodePublicKey as _;

use super::*;
use crate::transfer::import_plan::{ImportChoice, PreparedImport};
use crate::vault::{
    UnsealedVault, VaultArchiveEntry, VaultClient, VaultEntryMetadata, VaultResponse, WireSecret,
    decrypt_vault_archive, encrypt_vault_archive, read_vault_archive,
};

const PASSPHRASE: &[u8] = b"opal nebula lantern saffron velocity";

struct TestClient<'a>(&'a VaultService, &'a CallerIdentity);

impl VaultClient for TestClient<'_> {
    fn request(&self, request: &VaultRequest) -> VaultResult<VaultResponse> {
        let request = VaultRequest::decode(&request.encode()?)?;
        let response = self.0.handle(self.1, request, 101);
        VaultResponse::decode(&response.encode()?)
    }
}

#[test]
fn encrypted_archive_restores_the_original_keys_without_pairing_or_plaintext_inventory() {
    round_trip(Vault::create_for_test, Vault::unseal_for_test);
}

pub(super) fn round_trip(
    create: impl Fn(&Path) -> VaultResult<UnsealedVault>,
    reopen: impl Fn(&Path) -> VaultResult<UnsealedVault>,
) {
    let directory = tempfile::tempdir().unwrap();
    let source_root = directory.path().join("source");
    let destination_root = directory.path().join("destination");
    let manager = caller(1);
    let source = open(&source_root, create(&source_root).unwrap(), &manager);
    let destination = open(
        &destination_root,
        create(&destination_root).unwrap(),
        &manager,
    );
    let originals = register_originals(&source, &manager);

    let source_client = TestClient(&source, &manager);
    let pairing = "1".repeat(64);
    let request = |action| VaultRequest::new(action).unwrap();
    source_client
        .request(&request(VaultAction::Browser {
            action: crate::browser::WorkerAction::Pair {
                key: pairing.clone(),
            },
        }))
        .unwrap()
        .result
        .unwrap();
    let unauthorized = TestClient(&source, &caller(2))
        .request(&request(VaultAction::ExportPasskeyBackup {
            key: WireSecret::new(vec![42; 32]).unwrap(),
            cursor: None,
        }))
        .unwrap();
    assert!(unauthorized.result.is_err());

    let encrypted = export_archive(&source_client);
    check_restore(&TestClient(&destination, &manager), &encrypted);
    let state = destination.state.lock_live(Instant::now()).unwrap();
    assert!(
        state
            .store()
            .get_at(
                crate::DocumentKind::Authorization,
                crate::browser::PAIR_NAMESPACE,
                &crate::SecretAddress::new(pairing, None).unwrap(),
                101
            )
            .unwrap()
            .is_none()
    );
    drop(state);
    destination.seal().unwrap();
    drop(destination);

    let destination = open(
        &destination_root,
        reopen(&destination_root).unwrap(),
        &manager,
    );
    {
        let state = destination.state.lock_live(Instant::now()).unwrap();
        let accounts = state.store().passkey_accounts(RP.into(), None).unwrap();
        assert_eq!(
            accounts
                .iter()
                .filter(|account| account.account == "alice@example.test")
                .count(),
            3
        );
    }
    for original in &originals {
        let assertion = destination
            .assert_passkey(
                &manager,
                verified(ASSERT_CHALLENGE),
                original.credential_id,
                102,
            )
            .unwrap();
        assert_eq!(assertion.user_handle, USER_HANDLE);
        assert_eq!(assertion.authenticator_data[32], 0x0d);
        verify_signature(original, &assertion);
        if original.algorithm != -51
            && let Some(module) = std::env::var_os("FACTORSEAL_WEBAUTHN_SERVER")
        {
            verify_with_simplewebauthn(&module, original, &assertion);
        }
    }
}

fn register_originals(source: &VaultService, manager: &CallerIdentity) -> [Registration; 4] {
    let state = source.state.lock_live(Instant::now()).unwrap();
    [
        Algorithm::MlDsa44,
        Algorithm::MlDsa65,
        Algorithm::Es384,
        Algorithm::Esp384,
    ]
    .map(|algorithm| {
        state
            .store()
            .register_passkey(
                verified(REGISTER_CHALLENGE),
                algorithm,
                RegistrationUser {
                    handle: USER_HANDLE.to_vec(),
                    account: (algorithm != Algorithm::Esp384)
                        .then(|| "alice@example.test".to_owned()),
                    exclude: vec![],
                },
                Provenance::caller(manager, None),
                101,
            )
            .unwrap()
            .unwrap()
    })
}

fn export_archive(client: &TestClient<'_>) -> zeroize::Zeroizing<Vec<u8>> {
    let mut archive = read_vault_archive(client, 101).unwrap();
    assert_eq!(archive.entries.len(), 2);
    for entry in &archive.entries {
        let item = crate::personal::PersonalSecret::decode_current(entry.value.expose()).unwrap();
        assert!(item.passkey_sites().next().is_some());
    }
    let backup = archive.passkeys.as_ref().unwrap();
    assert_eq!(backup.entries.len(), 4);
    let first = &backup.entries[0];
    for domain in ["a..test", "-bad.test", "bad-.test"] {
        let mut malformed = first.clone();
        malformed.rp_id = domain.into();
        assert!(malformed.validate().is_err());
        assert!(crate::vault::passkey_backup::validate_cursor(&malformed.address_key()).is_err());
    }
    let request = VaultRequest::new(VaultAction::ExportPasskeyBackup {
        key: WireSecret::new(backup.key.expose().to_vec()).unwrap(),
        cursor: Some(first.address_key()),
    })
    .unwrap();
    let page = client.request(&request).unwrap().result.unwrap();
    assert!(
        matches!(page, VaultResponseBody::PasskeyBackupPage { entries, next_cursor: None } if entries.len() == 3)
    );
    archive.entries.push(ordinary_entry());
    let encrypted = encrypt_vault_archive(&archive, PASSPHRASE).unwrap();
    assert!(decrypt_vault_archive(&encrypted, b"wrong passphrase").is_err());
    assert!(
        !encrypted
            .windows(RP.len())
            .any(|part| part == RP.as_bytes())
    );
    encrypted
}

fn check_restore(client: &TestClient<'_>, encrypted: &[u8]) {
    let load = || decrypt_vault_archive(encrypted, PASSPHRASE).unwrap();
    let mut corrupt = load();
    corrupt
        .passkeys
        .as_mut()
        .unwrap()
        .entries
        .last_mut()
        .unwrap()
        .ciphertext[0] ^= 1;
    assert!(
        PreparedImport::archive(corrupt, 101)
            .unwrap()
            .commit(client, false)
            .is_err()
    );
    let empty = read_vault_archive(client, 101).unwrap();
    assert!(empty.entries.is_empty() && empty.passkeys.is_none());

    let skipped = PreparedImport::archive(load(), 101)
        .unwrap()
        .review(client)
        .unwrap();
    let choices = vec![ImportChoice::Skip; skipped.items().len()];
    assert_eq!(skipped.commit(client, &choices).unwrap().skipped, 3);
    let empty = read_vault_archive(client, 101).unwrap();
    assert!(empty.entries.is_empty() && empty.passkeys.is_none());

    // Select just one Website Login and then resume the same archive.
    let archive = load();
    let selected =
        crate::personal::PersonalSecret::decode_current(archive.entries[0].value.expose()).unwrap();
    let expected = selected.website_passkeys().count();
    let review = PreparedImport::archive(archive, 101)
        .unwrap()
        .review(client)
        .unwrap();
    let choices = [ImportChoice::Add, ImportChoice::Skip, ImportChoice::Skip];
    let partial = review.commit(client, &choices).unwrap();
    assert_eq!((partial.added, partial.skipped), (expected + 1, 2));
    let restored = read_vault_archive(client, 101).unwrap();
    assert_eq!(restored.entries.len(), 1);
    let keys = restored.passkeys.unwrap();
    assert_eq!(keys.entries.len(), expected);
    assert!(keys.entries.iter().all(|key| key.login_id == selected.id));

    let plan = PreparedImport::archive(load(), 101).unwrap();
    assert_eq!(plan.passkey_count(), 4);
    let resumed = plan.commit(client, false).unwrap();
    assert_eq!(resumed.added + partial.added, 7);
    assert_eq!(resumed.kept_existing, partial.added);
    let again = PreparedImport::archive(load(), 101)
        .unwrap()
        .commit(client, true)
        .unwrap();
    assert_eq!((again.replaced, again.kept_existing), (3, 4));
    assert_key_conflict(client, load());

    let transfer = read_vault_archive(client, 101).unwrap();
    assert_eq!(transfer.entries.len(), 3);
    assert_eq!(transfer.passkeys.unwrap().entries.len(), 4);
}

fn open(root: &Path, vault: UnsealedVault, manager: &CallerIdentity) -> VaultService {
    let service = VaultService::open(root, vault, 100, UnsealLeasePolicy::default()).unwrap();
    service.authorize_permission_manager(manager, 100).unwrap();
    service
}

fn ordinary_entry() -> VaultArchiveEntry {
    VaultArchiveEntry {
        metadata: VaultEntryMetadata {
            access_project: None,
            display_name: None,
            display_type: None,
            display_username: None,
            display_website: None,
            updated_at: None,
            favorite: false,
            document_kind: crate::DocumentKind::LocalKeyring,
            partition: b"ordinary-backup".to_vec(),
            address: crate::SecretAddress::new("example", None).unwrap(),
        },
        value: WireSecret::new(b"ordinary item".to_vec()).unwrap(),
        evict_at: None,
    }
}

fn assert_key_conflict(client: &TestClient<'_>, mut archive: crate::VaultArchive) {
    let backup = archive.passkeys.as_mut().unwrap();
    let entry = &mut backup.entries[0];
    let mut other_record = (-49_i32).to_be_bytes().to_vec();
    other_record.extend_from_slice(&[42; 32]);
    other_record.extend_from_slice(USER_HANDLE);
    let encrypted = crate::crypto::encrypt(
        crate::vault::passkey_backup::backup_key(&backup.key).unwrap(),
        &entry.associated_data(),
        &other_record,
    )
    .unwrap();
    entry.nonce = encrypted.nonce;
    entry.ciphertext = encrypted.ciphertext;
    let error = PreparedImport::archive(archive, 101)
        .unwrap()
        .commit(client, true)
        .unwrap_err();
    assert!(error.to_string().contains("before writing any items"));
}

fn verify_signature(registration: &Registration, assertion: &Assertion) {
    let message = signed_message(assertion);
    match registration.algorithm {
        -48 => {
            let key = ml_dsa::VerifyingKey::<ml_dsa::MlDsa44>::from_public_key_der(
                &registration.public_key,
            )
            .unwrap();
            key.verify(
                &message,
                &assertion.signature.as_slice().try_into().unwrap(),
            )
            .unwrap();
        }
        -49 => {
            let key = ml_dsa::VerifyingKey::<ml_dsa::MlDsa65>::from_public_key_der(
                &registration.public_key,
            )
            .unwrap();
            key.verify(
                &message,
                &assertion.signature.as_slice().try_into().unwrap(),
            )
            .unwrap();
        }
        -35 | -51 => {
            let key =
                p384::ecdsa::VerifyingKey::from_public_key_der(&registration.public_key).unwrap();
            key.verify(
                &message,
                &p384::ecdsa::DerSignature::from_bytes(&assertion.signature).unwrap(),
            )
            .unwrap();
        }
        _ => panic!("unexpected passkey algorithm"),
    }
}
