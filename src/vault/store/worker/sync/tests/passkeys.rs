use super::*;
use p384::ecdsa::{Signature, VerifyingKey, signature::Verifier as _};
use p384::pkcs8::DecodePublicKey as _;
use sha2::{Digest as _, Sha256};

use crate::vault::passkey::{Algorithm, Registration, RegistrationUser, VerifiedRequest};

#[cfg(all(target_os = "linux", feature = "transfer"))]
mod chromium;

fn pair(a: &Device, b: &Device) -> Membership {
    let membership = group(&[a, b]);
    a.configure(&membership);
    b.configure(&membership);
    send(a, b, &membership);
    membership
}

fn send(a: &Device, b: &Device, membership: &Membership) {
    let packet = a.prepare();
    a.stored(&packet, membership);
    b.receive(&packet);
}

#[test]
fn sync_preserves_a_website_logins_private_passkey_and_site_binding() {
    round_trip_passkey_keys(Device::new);
}

#[cfg(feature = "hardware")]
#[test]
#[ignore = "requires a physical TPM and uses only disposable vaults"]
fn physical_tpm_passkey_sync_transfers_only_active_keys() {
    round_trip_passkey_keys(|| {
        Device::with_vault(|root| {
            Vault::create(
                root,
                crate::vault::UnsealFactor::Password(b"opal nebula lantern saffron velocity"),
                false,
            )
        })
    });
}

fn request(origin: &str, rp: &str, challenge: &[u8]) -> VerifiedRequest {
    VerifiedRequest::after_user_verification(origin, rp, challenge).unwrap()
}

fn register(device: &Device, origin: &str, rp: &str, challenge: u8, handle: u8) -> Registration {
    device
        .store
        .register_passkey(
            request(origin, rp, &[challenge; 32]),
            Algorithm::Es384,
            RegistrationUser {
                handle: vec![handle],
                account: Some("alice@example.test".into()),
                exclude: vec![],
            },
            Provenance::Redacted,
            10,
        )
        .unwrap()
        .unwrap()
}

fn resolve_conflict(b: &Device, login: &PersonalSecret, registration: &Registration) {
    assert!(matches!(
        b.store.passkey_accounts("example.test".into(), None),
        Err(VaultError::Conflict)
    ));
    assert!(
        b.store
            .passkey_accounts("different.test".into(), None)
            .unwrap()
            .is_empty()
    );
    assert!(matches!(
        b.store.register_passkey(
            request("https://example.test", "example.test", &[3; 32]),
            Algorithm::Es384,
            RegistrationUser {
                handle: vec![42],
                account: None,
                exclude: vec![registration.credential_id],
            },
            Provenance::Redacted,
            10,
        ),
        Err(VaultError::Conflict)
    ));
    let resolution = b.service();
    let conflict = resolution.personal_sync_conflicts(&login.id).unwrap();
    let chosen = conflict
        .values
        .into_iter()
        .flatten()
        .find(|candidate| candidate.passkey_sites().next().is_some())
        .unwrap();
    resolution
        .resolve_personal_sync(&login.id, &conflict.heads, Some(chosen))
        .unwrap();

    let mut received = b.read(&login.id).unwrap().unwrap();
    assert_eq!(
        received.passkey_sites().collect::<Vec<_>>(),
        ["example.test"]
    );
    assert_eq!(
        received.sections[0].fields[1].text(),
        Some("existing password")
    );
    let mut forged = serde_json::to_value(&received).unwrap();
    forged["passkeys"][0]["record"] = serde_json::json!([42, 42]);
    assert!(matches!(
        b.store.put_at(
            DocumentKind::LocalKeyring,
            PERSONAL_SECRET_NAMESPACE,
            &SecretAddress::new(&login.id, None).unwrap(),
            &serde_json::to_vec(&forged).unwrap(),
            None,
            &Provenance::Redacted,
            10,
        ),
        Err(VaultError::Protocol(_))
    ));
    received.sections[0].fields[2].value = "https://different.test".into();
    b.put(&received);
}

fn remove(b: &Device, login: &PersonalSecret, registration: &Registration) {
    use crate::vault::{
        CallerIdentity, CallerPlatform, GrantPermission, VaultAction, VaultMutation, VaultRequest,
        VaultResponseBody, WireSecretAddress,
    };

    let resolution = b.service();
    let manager = CallerIdentity::new(
        CallerPlatform::Linux,
        "uid:1000",
        "test desktop",
        [7; 32],
        None,
    )
    .unwrap();
    resolution
        .authorize_namespace(
            &manager,
            PERSONAL_SECRET_NAMESPACE,
            [GrantPermission::Get, GrantPermission::Put],
            None,
            10,
        )
        .unwrap();
    let address = WireSecretAddress::new(login.id.clone(), None);
    let value = b.read(&login.id).unwrap().unwrap().encode().unwrap();
    let request_to_remove = VaultRequest::new(VaultAction::Mutate {
        namespace: PERSONAL_SECRET_NAMESPACE.to_vec(),
        mutations: vec![
            VaultMutation::Check {
                address: WireSecretAddress::new(login.id.clone(), None),
                expected_sha256: Some(Sha256::digest(&value).into()),
            },
            VaultMutation::RemovePasskey {
                address,
                rp_id: "example.test".into(),
                credential_id: registration.credential_id,
            },
        ],
    })
    .unwrap();
    let request_to_remove = VaultRequest::decode(&request_to_remove.encode().unwrap()).unwrap();
    let result = resolution.handle(&manager, request_to_remove, 10).result;
    assert!(
        matches!(result, Ok(VaultResponseBody::Mutated)),
        "{result:?}"
    );
}

fn round_trip_passkey_keys(device: impl Fn() -> Device) {
    let a = device();
    let b = device();
    let mut login = PersonalSecret::login(
        "Example".into(),
        "https://example.test",
        "alice@example.test",
    );
    login.set_password("existing password");
    a.put(&login);
    let membership = pair(&a, &b);
    let mut competing_edit = b.read(&login.id).unwrap().unwrap();
    competing_edit.title = "Offline title".into();
    b.put(&competing_edit);

    let registration = register(&a, "https://example.test", "example.test", 1, 42);
    let old_packet = a
        .service()
        .prepare_personal_sync_publication()
        .unwrap()
        .unwrap();
    send(&a, &b, &membership);

    resolve_conflict(&b, &login, &registration);
    send(&b, &a, &membership);

    let assert_for = |device: &Device, origin, rp| {
        device
            .store
            .assert_passkey(request(origin, rp, &[2; 32]), registration.credential_id)
    };
    for device in [&a, &b] {
        let assertion = assert_for(device, "https://example.test", "example.test").unwrap();
        assert_eq!(assertion.user_handle, [42]);
        let mut signed = assertion.authenticator_data.to_vec();
        signed.extend_from_slice(&Sha256::digest(assertion.client_data_json));
        VerifyingKey::from_public_key_der(&registration.public_key)
            .unwrap()
            .verify(&signed, &Signature::from_der(&assertion.signature).unwrap())
            .unwrap();
        assert!(matches!(
            assert_for(device, "https://different.test", "different.test"),
            Err(VaultError::AuthorizationRequired)
        ));
    }

    let active = register(&a, "https://different.test", "different.test", 4, 43);
    send(&a, &b, &membership);

    remove(&b, &login, &registration);
    send(&b, &a, &membership);
    let edited = a.read(&login.id).unwrap().unwrap();
    assert!(edited.passkey_sites().eq(["different.test"]));
    assert_eq!(
        edited.sections[0].fields[1].text(),
        Some("existing password")
    );
    assert!(matches!(
        assert_for(&a, "https://example.test", "example.test"),
        Err(VaultError::AuthorizationRequired)
    ));

    let c = device();
    let expanded =
        Membership::new([7; 16], 2, vec![a.identity(), b.identity(), c.identity()]).unwrap();
    a.configure(&expanded);
    c.configure(&expanded);
    send(&a, &c, &expanded);
    assert!(c.service().receive_personal_sync(&old_packet).is_err());
    assert!(
        c.read(&login.id)
            .unwrap()
            .unwrap()
            .passkey_sites()
            .eq(["different.test"])
    );
    assert!(matches!(
        assert_for(&c, "https://example.test", "example.test"),
        Err(VaultError::AuthorizationRequired)
    ));
    let assertion = c
        .store
        .assert_passkey(
            request("https://different.test", "different.test", &[5; 32]),
            active.credential_id,
        )
        .unwrap();
    let mut signed = assertion.authenticator_data.to_vec();
    signed.extend_from_slice(&Sha256::digest(assertion.client_data_json));
    VerifyingKey::from_public_key_der(&active.public_key)
        .unwrap()
        .verify(&signed, &Signature::from_der(&assertion.signature).unwrap())
        .unwrap();
}
