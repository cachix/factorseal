use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use ciborium::value::Value;
use sha2::{Digest, Sha256};

use super::*;
use crate::vault::{
    CallerPlatform, UnsealLeasePolicy, Vault, VaultAction, VaultRequest, VaultResponseBody,
};

#[cfg(feature = "transfer")]
mod backup;

const RP: &str = "example.test";
const ORIGIN: &str = "https://example.test";
const REGISTER_CHALLENGE: &[u8] = &[1; 32];
const ASSERT_CHALLENGE: &[u8] = &[2; 32];
const USER_HANDLE: &[u8] = b"test-user-handle";
const ML_DSA_65: i32 = -49;

fn caller(id: u8) -> CallerIdentity {
    CallerIdentity::new(
        CallerPlatform::Linux,
        "uid:1000",
        "test desktop",
        [id; 32],
        None,
    )
    .unwrap()
}

fn verified(challenge: &[u8]) -> VerifiedRequest {
    VerifiedRequest::after_user_verification(ORIGIN, RP, challenge).unwrap()
}

fn round_trip(offered: &[i32], compatibility: Compatibility) -> (Registration, Assertion) {
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path().join("vault");
    let manager = caller(1);
    let default_lease = UnsealLeasePolicy::default();
    let service = VaultService::open(
        &root,
        Vault::create_for_test(&root).unwrap(),
        100,
        default_lease,
    )
    .unwrap();
    service.authorize_permission_manager(&manager, 100).unwrap();

    assert!(matches!(
        service.register_passkey(
            &caller(2),
            verified(REGISTER_CHALLENGE),
            USER_HANDLE,
            &[ML_DSA_65],
            compatibility,
            100
        ),
        Err(VaultError::AuthorizationRequired)
    ));
    assert!(matches!(
        service.register_passkey(
            &manager,
            verified(REGISTER_CHALLENGE),
            USER_HANDLE,
            &[-7],
            compatibility,
            100
        ),
        Err(VaultError::Protocol(_))
    ));
    let registration = service
        .register_passkey(
            &manager,
            verified(REGISTER_CHALLENGE),
            USER_HANDLE,
            offered,
            compatibility,
            101,
        )
        .unwrap();

    let inventory = service.handle(
        &manager,
        VaultRequest::new(VaultAction::ListVaultEntries {
            cursor: None,
            limit: crate::MAX_LIST_PAGE_SIZE,
        })
        .unwrap(),
        101,
    );
    let VaultResponseBody::VaultEntries { entries, .. } = inventory.result.unwrap() else {
        panic!("expected the vault inventory");
    };
    assert!(
        entries
            .iter()
            .all(|entry| entry.document_kind != crate::DocumentKind::Authorization)
    );
    service.seal().unwrap();
    assert!(matches!(
        service.assert_passkey(
            &manager,
            verified(ASSERT_CHALLENGE),
            registration.credential_id,
            102
        ),
        Err(VaultError::Sealed)
    ));
    drop(service);

    let service = VaultService::open(
        &root,
        Vault::unseal_for_test(&root).unwrap(),
        103,
        default_lease,
    )
    .unwrap();
    let unrelated = VerifiedRequest::after_user_verification(
        "https://unrelated.test",
        "unrelated.test",
        ASSERT_CHALLENGE,
    )
    .unwrap();
    assert!(matches!(
        service.assert_passkey(&manager, unrelated, registration.credential_id, 103),
        Err(VaultError::AuthorizationRequired)
    ));
    let assertion = service
        .assert_passkey(
            &manager,
            verified(ASSERT_CHALLENGE),
            registration.credential_id,
            104,
        )
        .unwrap();
    assert_client_data(&registration.client_data_json, "create", REGISTER_CHALLENGE);
    assert_client_data(&assertion.client_data_json, "get", ASSERT_CHALLENGE);
    (registration, assertion)
}

fn assert_client_data(bytes: &[u8], ceremony: &str, challenge: &[u8]) {
    // The signature covers the hash of these exact bytes, including member order.
    let challenge = URL_SAFE_NO_PAD.encode(challenge);
    let expected = format!(
        r#"{{"type":"webauthn.{ceremony}","challenge":"{challenge}","origin":"{ORIGIN}","crossOrigin":false}}"#
    );
    assert_eq!(bytes, expected.as_bytes());
}

fn registered_key(registration: &Registration) -> Value {
    let attestation: Value =
        ciborium::from_reader(registration.attestation_object.as_slice()).unwrap();
    let fields = attestation.as_map().unwrap();
    assert_eq!(fields.len(), 3);
    assert!(fields.contains(&(Value::from("fmt"), Value::from("none"))));
    assert!(fields.contains(&(Value::from("attStmt"), Value::Map(vec![]))));
    let auth_data = fields
        .iter()
        .find_map(|(key, value)| {
            (key.as_text() == Some("authData")).then(|| value.as_bytes().unwrap())
        })
        .unwrap();
    assert_eq!(auth_data, &registration.authenticator_data);
    assert_eq!(&auth_data[..32], Sha256::digest(RP).as_slice());
    assert_eq!(&auth_data[32..37], &[0x4d, 0, 0, 0, 0]);
    assert_eq!(&auth_data[37..53], &[0; 16]);
    assert_eq!(&auth_data[53..55], &[0, 32]);
    assert_eq!(&auth_data[55..87], &registration.credential_id);
    ciborium::from_reader(&auth_data[87..]).unwrap()
}

fn signed_message(assertion: &Assertion) -> Vec<u8> {
    let mut signed = assertion.authenticator_data.to_vec();
    signed.extend_from_slice(&Sha256::digest(&assertion.client_data_json));
    signed
}

#[test]
fn persists_passkey_across_sealing_and_signs_correct_webauthn_data() {
    let (registration, assertion) = round_trip(&[-7, ML_DSA_65], Compatibility::PostQuantumOnly);
    let key = registered_key(&registration);
    let encoded = key.as_map().unwrap();
    assert_eq!(encoded[0], (Value::from(1), Value::from(7)));
    assert_eq!(encoded[1], (Value::from(3), Value::from(ML_DSA_65)));
    assert_eq!(encoded[2].0, Value::from(-1));
    let public_key = encoded[2].1.as_bytes().unwrap();
    assert_eq!(public_key.len(), 1952);

    assert_eq!(assertion.credential_id, registration.credential_id);
    assert_eq!(assertion.user_handle, USER_HANDLE);
    assert_eq!(
        &assertion.authenticator_data[..32],
        Sha256::digest(RP).as_slice()
    );
    assert_eq!(&assertion.authenticator_data[32..], &[0x0d, 0, 0, 0, 0]);
    let mut signed = signed_message(&assertion);
    crate::vault::signature::verify(public_key, &signed, &assertion.signature).unwrap();
    signed[37] ^= 1;
    assert!(crate::vault::signature::verify(public_key, &signed, &assertion.signature).is_err());
}

#[test]
fn registration_prefers_ml_dsa_and_requires_opt_in_for_p384() {
    use Compatibility::{AllowP384, PostQuantumOnly};
    for (offered, compatibility, expected) in [
        (&[-35, -48, -49][..], AllowP384, Some(-48)),
        (&[-49, -48, -7][..], PostQuantumOnly, Some(-49)),
        (&[-50, -49][..], PostQuantumOnly, Some(-49)),
        (&[-35, -7][..], PostQuantumOnly, None),
        (&[-7, -35][..], AllowP384, Some(-35)),
        (&[-51, -35][..], AllowP384, Some(-51)),
        (&[-7, -8, -257][..], AllowP384, None),
    ] {
        assert_eq!(
            Algorithm::select(offered, compatibility).map(Algorithm::id),
            expected
        );
    }
}

#[test]
fn preserves_the_site_offered_p384_identifier() {
    use p384::ecdsa::{DerSignature, VerifyingKey, signature::Verifier as _};

    let (registration, assertion) = round_trip(&[-51, -35], Compatibility::AllowP384);
    assert_eq!(registration.algorithm, -51);
    let key = registered_key(&registration);
    let encoded = key.as_map().unwrap();
    assert_eq!(encoded[0], (Value::from(1), Value::from(2)));
    assert_eq!(encoded[1], (Value::from(3), Value::from(-51)));
    assert_eq!(encoded[2], (Value::from(-1), Value::from(2)));
    assert_eq!(encoded[3].0, Value::from(-2));
    assert_eq!(encoded[4].0, Value::from(-3));
    let mut point = vec![4];
    point.extend_from_slice(encoded[3].1.as_bytes().unwrap());
    point.extend_from_slice(encoded[4].1.as_bytes().unwrap());
    let public_key = VerifyingKey::from_sec1_bytes(&point).unwrap();
    let signature = DerSignature::from_bytes(&assertion.signature).unwrap();
    public_key
        .verify(&signed_message(&assertion), &signature)
        .unwrap();
}

#[test]
fn parent_passkey_preserves_requesting_origin_and_hashes_only_the_rp_id() {
    let origin = "https://login.example.co.uk:8443";
    let rp = "example.co.uk";
    let request = VerifiedRequest::after_user_verification(origin, rp, ASSERT_CHALLENGE).unwrap();
    let data = request
        .client_data(passkey_types::webauthn::ClientDataType::Get)
        .unwrap();
    let json: serde_json::Value = serde_json::from_slice(&data).unwrap();
    assert_eq!(json["origin"], origin);
    assert_eq!(
        request.authenticator_data().rp_id_hash(),
        Sha256::digest(rp).as_slice()
    );
}

#[test]
fn rejects_mismatched_and_uncanonical_passkey_origins() {
    for (origin, rp) in [
        ("https://unrelated.test", RP),
        ("https://badexample.test", RP),
        ("https://example.test", "login.example.test"),
        ("https://login.example.co.uk", "co.uk"),
        ("https://tenant.github.io", "github.io"),
        ("https://co.uk", "co.uk"),
        ("https://localhost", "localhost"),
        ("https://login..example.test", RP),
        ("https://login.example.test", "Example.test"),
        ("http://login.example.test", RP),
        ("https://example.test/path", RP),
        ("https://EXAMPLE.test", RP),
        ("http://example.test", RP),
        ("https://127.0.0.1", "127.0.0.1"),
    ] {
        assert!(VerifiedRequest::after_user_verification(origin, rp, ASSERT_CHALLENGE).is_err());
    }
    assert!(VerifiedRequest::after_user_verification(ORIGIN, RP, &[0; 15]).is_err());
}

#[test]
fn paired_browser_needs_fresh_verification_and_the_matching_document_confirmation() {
    browser_round_trip(Vault::create_for_test, Vault::unseal_for_test);
}

#[cfg(target_os = "linux")]
#[test]
#[ignore = "requires access to the physical TPM device; only uses temporary vaults"]
fn physical_tpm_verifies_browser_passkeys_and_restore() {
    let factor = || crate::vault::UnsealFactor::Password(b"opal nebula lantern saffron velocity");
    let create = |root: &std::path::Path| Vault::create(root, factor(), false);
    let reopen = |root: &std::path::Path| Vault::unseal(root, factor());
    browser_round_trip(create, reopen);
    #[cfg(feature = "transfer")]
    backup::round_trip(create, reopen);
}

#[allow(clippy::too_many_lines)] // Exercise the same pairing, tickets, and stored account throughout the ceremony.
fn browser_round_trip(
    create: impl Fn(&std::path::Path) -> VaultResult<crate::UnsealedVault>,
    reopen: impl Fn(&std::path::Path) -> VaultResult<crate::UnsealedVault>,
) {
    use crate::browser::passkey::{Ceremony, PasskeyApproval, PasskeyCredential, PasskeyRequest};
    use crate::browser::{Action, Command, Signed, WorkerAction, WorkerReply};
    use ed25519_dalek::{Signer, SigningKey};

    let directory = tempfile::tempdir().unwrap();
    let root = directory.path().join("vault");
    let manager = caller(1);
    let service = VaultService::open(
        &root,
        create(&root).unwrap(),
        100,
        UnsealLeasePolicy::default(),
    )
    .unwrap();
    service.authorize_permission_manager(&manager, 100).unwrap();
    let browser = SigningKey::from_bytes(&[11; 32]);
    let other = SigningKey::from_bytes(&[12; 32]);
    let signed = |key: &SigningKey, session: &str, sequence, action| {
        let payload = serde_json::to_string(&Command {
            version: 1,
            session: session.repeat(64),
            sequence,
            browser: None,
            action,
        })
        .unwrap();
        Signed {
            key: hex::encode(key.verifying_key().as_bytes()),
            signature: hex::encode(key.sign(payload.as_bytes()).to_bytes()),
            payload,
        }
    };
    let call = |action| {
        service
            .handle(
                &manager,
                VaultRequest::new(VaultAction::Browser { action }).unwrap(),
                101,
            )
            .result
            .map(|reply| match reply {
                VaultResponseBody::Browser { reply } => reply,
                _ => panic!("expected browser reply"),
            })
    };
    for pair in [&browser, &other] {
        assert!(matches!(
            call(WorkerAction::Pair {
                key: hex::encode(pair.verifying_key().as_bytes())
            }),
            Ok(WorkerReply::Done)
        ));
    }

    let lookup = |sequence, origin: &str, ceremony, challenge| {
        call(WorkerAction::Lookup {
            request: signed(
                &browser,
                "a",
                sequence,
                Action::Passkey {
                    origin: origin.into(),
                    document: "document".into(),
                    request: PasskeyRequest {
                        rp_id: url::Url::parse(origin).unwrap().host_str().unwrap().into(),
                        challenge: URL_SAFE_NO_PAD.encode(challenge),
                        ceremony,
                    },
                },
            ),
        })
    };
    let create = |exclude| Ceremony::Create {
        user_handle: URL_SAFE_NO_PAD.encode(USER_HANDLE),
        account: "test@example.test".into(),
        algorithms: vec![-7, -48, -49],
        exclude,
    };
    let ticket = |reply| match reply {
        WorkerReply::PasskeyReview { ticket, accounts } => (ticket, accounts),
        _ => panic!("expected passkey approval"),
    };
    let confirm = |key: &SigningKey, session: &str, sequence, approval: &PasskeyApproval| {
        signed(
            key,
            session,
            sequence,
            Action::Confirm {
                nonce: approval.ticket.clone(),
            },
        )
    };
    let proof = |approval: &PasskeyApproval| {
        reopen(&root)
            .unwrap()
            .sign_passkey_approval(approval)
            .unwrap()
    };
    let finish = |approval: PasskeyApproval, proof, confirmation| {
        call(WorkerAction::FinishPasskey {
            approval,
            proof,
            confirmation,
        })
    };
    let register = |sequence, exclude| {
        let (ticket, candidates) =
            ticket(lookup(sequence, ORIGIN, create(exclude), REGISTER_CHALLENGE).unwrap());
        assert!(candidates.is_empty());
        PasskeyApproval {
            ticket,
            credential_id: None,
            allow_p384: false,
        }
    };
    let approval = register(1, vec![]);
    let confirmation = confirm(&browser, "a", 2, &approval);
    assert!(finish(approval.clone(), vec![], confirmation.clone()).is_err());
    assert!(finish(approval.clone(), proof(&approval), confirmation).is_err());

    let approval = register(3, vec![]);
    assert!(
        finish(
            approval.clone(),
            proof(&approval),
            confirm(&other, "a", 4, &approval)
        )
        .is_err()
    );
    let approval = register(5, vec![]);
    assert!(
        finish(
            approval.clone(),
            proof(&approval),
            confirm(&browser, "b", 6, &approval)
        )
        .is_err()
    );
    let approval = register(7, vec![]);
    let WorkerReply::Passkey {
        credential: PasskeyCredential::Create { id, algorithm, .. },
    } = finish(
        approval.clone(),
        proof(&approval),
        confirm(&browser, "a", 8, &approval),
    )
    .unwrap()
    else {
        panic!("expected registration");
    };
    assert_eq!(algorithm, -48);
    let approval = register(9, vec![id.clone()]);
    assert!(matches!(
        finish(
            approval.clone(),
            proof(&approval),
            confirm(&browser, "a", 10, &approval)
        ),
        Ok(WorkerReply::PasskeyExcluded)
    ));
    assert!(matches!(
        lookup(
            11,
            "https://other.example.test",
            Ceremony::Get { allow: None },
            ASSERT_CHALLENGE
        ),
        Ok(WorkerReply::UseNative)
    ));
    assert!(matches!(
        lookup(
            12,
            ORIGIN,
            Ceremony::Get {
                allow: Some(vec![URL_SAFE_NO_PAD.encode([9; 32])])
            },
            ASSERT_CHALLENGE
        ),
        Ok(WorkerReply::UseNative)
    ));

    let (ticket, accounts) = ticket(
        lookup(
            13,
            ORIGIN,
            Ceremony::Get {
                allow: Some(vec![id.clone()]),
            },
            ASSERT_CHALLENGE,
        )
        .unwrap(),
    );
    assert_eq!(accounts.len(), 1);
    assert_eq!(accounts[0].account, "test@example.test");
    assert_eq!(URL_SAFE_NO_PAD.encode(accounts[0].credential_id), id);
    let approval = PasskeyApproval {
        ticket,
        credential_id: Some(accounts[0].credential_id),
        allow_p384: false,
    };
    let WorkerReply::Passkey {
        credential:
            PasskeyCredential::Get {
                id: asserted,
                user_handle,
                ..
            },
    } = finish(
        approval.clone(),
        proof(&approval),
        confirm(&browser, "a", 14, &approval),
    )
    .unwrap()
    else {
        panic!("expected assertion");
    };
    assert_eq!(asserted, id);
    assert_eq!(USER_HANDLE, URL_SAFE_NO_PAD.decode(user_handle).unwrap());
}

#[test]
#[ignore = "requires Node with ML-DSA Web Crypto and FACTORSEAL_WEBAUTHN_SERVER pointing to SimpleWebAuthn's ESM entry"]
fn verifies_passkey_with_simplewebauthn() {
    let module = std::env::var_os("FACTORSEAL_WEBAUTHN_SERVER").expect("set verifier module path");
    for (offered, compatibility, expected) in [
        (&[-35, -49, -48][..], Compatibility::AllowP384, ML_DSA_65),
        (&[-48, -49][..], Compatibility::PostQuantumOnly, -48),
        (&[-7, -35][..], Compatibility::AllowP384, -35),
    ] {
        let (registration, assertion) = round_trip(offered, compatibility);
        assert_eq!(registration.algorithm, expected);
        verify_with_simplewebauthn(&module, &registration, &assertion);
    }
}

fn verify_with_simplewebauthn(
    module: &std::ffi::OsStr,
    registration: &Registration,
    assertion: &Assertion,
) {
    use std::io::Write;
    use std::process::{Command, Stdio};

    let encode = |bytes: &[u8]| URL_SAFE_NO_PAD.encode(bytes);
    let id = encode(&registration.credential_id);
    let fixture = serde_json::json!({
        "algorithm": registration.algorithm,
        "rpId": RP,
        "origin": ORIGIN,
        "registrationChallenge": encode(REGISTER_CHALLENGE),
        "assertionChallenge": encode(ASSERT_CHALLENGE),
        "registration": {
            "id": id, "rawId": id, "type": "public-key", "clientExtensionResults": {},
            "response": {
                "attestationObject": encode(&registration.attestation_object),
                "clientDataJSON": encode(&registration.client_data_json)
            }
        },
        "assertion": {
            "id": id, "rawId": id, "type": "public-key", "clientExtensionResults": {},
            "response": {
                "authenticatorData": encode(&assertion.authenticator_data),
                "signature": encode(&assertion.signature),
                "clientDataJSON": encode(&assertion.client_data_json),
                "userHandle": encode(&assertion.user_handle)
            }
        }
    });
    let mut child = Command::new("node")
        .args(["--input-type=module", "--eval", include_str!("verify.mjs")])
        .arg(module)
        .stdin(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(fixture.to_string().as_bytes())
        .unwrap();
    assert!(child.wait().unwrap().success());
}
