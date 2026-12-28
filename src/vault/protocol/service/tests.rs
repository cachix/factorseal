use std::time::{Duration, Instant};

#[test]
fn result_delivery_is_bounded_by_both_grant_and_record_expiry() {
    for (grant_expiry, record_expiry) in [(200, 150), (150, 200)] {
        let (_directory, service) = service(100, UnsealLeasePolicy::default());
        let caller = caller();
        service
            .authorize_namespace(
                &caller,
                b"deadline",
                [GrantPermission::Get],
                Some(grant_expiry),
                100,
            )
            .unwrap();
        {
            let state = service.state.lock_live(Instant::now()).unwrap();
            state
                .store()
                .put_at(
                    DocumentKind::LocalKeyring,
                    b"deadline",
                    &SecretAddress::new("TOKEN", None).unwrap(),
                    b"value",
                    Some(record_expiry),
                    &Provenance::caller(&caller, None),
                    100,
                )
                .unwrap();
        }
        let start = Instant::now();
        let request = VaultRequest::new(VaultAction::Get {
            namespace: b"deadline".to_vec(),
            address: WireSecretAddress::new("TOKEN", None),
        })
        .unwrap();
        let mut response = service.handle(&caller, request, 100);
        assert!(matches!(
            response.result,
            Ok(VaultResponseBody::Secret { value: Some(_) })
        ));
        assert!(response.delivery_deadline.unwrap() <= start + Duration::from_secs(50));
        response.delivery_deadline = Some(Instant::now());
        assert!(matches!(response.encode(), Err(VaultError::Sealed)));
    }
}

#[test]
fn sealing_invalidates_a_response_that_has_not_been_sent() {
    let (_directory, service) = service(100, UnsealLeasePolicy::default());
    let response = service.handle(
        &caller(),
        VaultRequest::new(VaultAction::Status).unwrap(),
        100,
    );
    assert!(response.encode().is_ok());
    service.seal().unwrap();
    assert!(matches!(response.encode(), Err(VaultError::Sealed)));
}

#[test]
fn queued_request_is_rejected_after_absolute_expiry() {
    use std::sync::{Arc, mpsc};
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path().join("factorseal");
    let store = VaultStore::open(&root, Vault::create_for_test(&root).unwrap()).unwrap();
    let caller = caller();
    let address = SecretAddress::new("queued-secret", None).unwrap();
    store_grant(
        &store,
        &caller,
        GrantTarget::Namespace {
            scope: DocumentKind::LocalKeyring,
            namespace: b"audit",
        },
        [GrantPermission::Get],
        None,
        100,
    )
    .unwrap();
    store
        .put_at(
            DocumentKind::LocalKeyring,
            b"audit",
            &address,
            b"value-after-expiry",
            None,
            &Provenance::caller(&caller, None),
            100,
        )
        .unwrap();
    let started = Instant::now();
    let service = Arc::new(
        VaultService::new(
            store,
            100,
            UnsealLeasePolicy {
                idle_timeout: Duration::from_millis(200),
                maximum_lifetime: Duration::from_millis(200),
            },
        )
        .unwrap(),
    );
    let guard = service.state.lock_live(Instant::now()).unwrap();
    let queued = Arc::clone(&service);
    let (sender, receiver) = mpsc::channel();
    let join = std::thread::spawn(move || {
        let request = VaultRequest::new(VaultAction::Get {
            namespace: b"audit".to_vec(),
            address: WireSecretAddress::new("queued-secret", None),
        })
        .unwrap();
        sender.send(()).unwrap();
        queued.handle(&caller, request, 100)
    });
    receiver.recv().unwrap();
    std::thread::sleep(Duration::from_millis(500));
    drop(guard);
    let response = join.join().unwrap();
    assert!(started.elapsed() > Duration::from_millis(200));
    assert!(matches!(
        response.result,
        Err(VaultResponseError {
            code: VaultResponseErrorCode::Sealed,
            ..
        })
    ));
    assert!(service.is_seal_complete());
}

use super::super::grant::{
    GrantTarget, list_granted_permissions, promote_permission, revoke_permission, store_grant,
};
use super::super::wire::SINGLE_USE_GRANT_SECONDS;
use super::*;
use crate::vault::{
    AccessOutcome, AccessRecord, AccessRequester, DeviceKeyId, HistoryEntry, HistoryOperation,
    MAX_HISTORY_PAGE_SIZE, Permission, PermissionOperation, PermissionPrincipal, Provenance,
    SecretAddress, ServiceReason, VaultEntryImportStatus, VaultEntryMetadata, VersionId,
};
use crate::{DocumentKind, MAX_LIST_PAGE_SIZE, SecretSpecAddress, SecretSpecCoordinates, Vault};

fn service(now: u64, policy: UnsealLeasePolicy) -> (tempfile::TempDir, VaultService) {
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path().join("factorseal");
    let unsealed = Vault::create_for_test(&root).unwrap();
    let store = VaultStore::open(root, unsealed).unwrap();
    (directory, VaultService::new(store, now, policy).unwrap())
}

#[cfg(all(
    feature = "personal-sync",
    any(target_os = "linux", target_os = "macos")
))]
#[test]
fn sudo_signatures_are_bound_to_their_purpose_and_require_a_live_vault() {
    use crate::desktop_worker::sync::{Command, Reply};

    let uid = crate::sudo::current_uid();
    if uid == 0 {
        return;
    }
    let (directory, service) = service(100, UnsealLeasePolicy::default());
    let metadata = Vault::inspect(directory.path().join("factorseal")).unwrap();
    let request = crate::sudo::Request {
        uid,
        challenge: [7; 32],
        invocation: "sudo \"id\"".into(),
    };
    let request_payload = request.payload().unwrap();
    let Reply::SudoSignature(signature) = Command::ApproveSudo(request.clone())
        .execute(&service)
        .unwrap()
    else {
        panic!("expected a sudo approval signature");
    };
    crate::vault::signature::verify(metadata.public_signing_key(), &request_payload, &signature)
        .unwrap();
    let enrollment = crate::sudo::EnrollmentRequest {
        uid,
        challenge: request.challenge,
        fingerprint: crate::sudo::key_fingerprint(metadata.public_signing_key()),
    };
    let Reply::SudoSignature(proof) = Command::EnrollSudo(enrollment.clone())
        .execute(&service)
        .unwrap()
    else {
        panic!("expected a sudo enrollment signature");
    };
    crate::vault::signature::verify(metadata.public_signing_key(), &enrollment.payload(), &proof)
        .unwrap();
    assert!(
        crate::vault::signature::verify(metadata.public_signing_key(), &request_payload, &proof)
            .is_err()
    );
    service.seal().unwrap();
    assert!(matches!(
        Command::ApproveSudo(request).execute(&service),
        Err(VaultError::Sealed)
    ));
    assert!(matches!(
        Command::EnrollSudo(enrollment).execute(&service),
        Err(VaultError::Sealed)
    ));
}

fn caller() -> CallerIdentity {
    CallerIdentity::new(
        CallerPlatform::Linux,
        "uid:1000",
        "dev.secretspec.cli",
        [7; 32],
        None,
    )
    .unwrap()
}

fn authorization_generation(directory: &tempfile::TempDir) -> i64 {
    tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap().block_on(async {
        let path = directory.path().join("factorseal").join(crate::vault::DATABASE_FILE);
        let database = turso::Builder::new_local(path.to_str().unwrap()).build().await.unwrap();
        let connection = database.connect().unwrap();
        let mut rows = connection.query(
            "SELECT COALESCE(MAX(generation), 0) FROM documents WHERE document_kind = 'authorization'", ()
        ).await.unwrap();
        let row = rows.next().await.unwrap().unwrap();
        let turso::Value::Integer(generation) = row.get_value(0).unwrap() else { panic!("expected generation"); };
        generation
    })
}

#[test]
fn authorization_batch_writes_once_and_unchanged_restarts_write_nothing() {
    let (directory, service) = service(100, UnsealLeasePolicy::default());
    let cli = caller();
    let desktop =
        CallerIdentity::new(CallerPlatform::Linux, "uid:1000", "desktop", [8; 32], None).unwrap();
    let grants = [
        GrantAuthorization {
            caller: &cli,
            target: GrantAuthorizationTarget::Kind {
                kind: DocumentKind::SecretSpecProject,
            },
            permissions: &[
                GrantPermission::List,
                GrantPermission::Get,
                GrantPermission::Put,
                GrantPermission::Delete,
            ],
            expires_at: None,
        },
        GrantAuthorization {
            caller: &desktop,
            target: GrantAuthorizationTarget::Namespace {
                scope: DocumentKind::LocalKeyring,
                namespace: b"personal",
            },
            permissions: &[GrantPermission::List, GrantPermission::Get],
            expires_at: None,
        },
        GrantAuthorization {
            caller: &desktop,
            target: GrantAuthorizationTarget::PermissionManagement,
            permissions: &[GrantPermission::ManagePermissions],
            expires_at: None,
        },
    ];
    service.authorize_batch(&grants, 100).unwrap();
    assert_eq!(authorization_generation(&directory), 1);
    service.authorize_batch(&grants, 101).unwrap();
    assert_eq!(authorization_generation(&directory), 1);
    // Individual authorization entry points have the same no-op behavior.
    service
        .authorize_namespace(&desktop, b"personal", [GrantPermission::Get], None, 102)
        .unwrap();
    assert_eq!(authorization_generation(&directory), 1);
    let request = || {
        VaultRequest::new(VaultAction::Get {
            namespace: b"personal".to_vec(),
            address: WireSecretAddress::new("token", None),
        })
        .unwrap()
    };
    assert!(matches!(
        service.handle(&desktop, request(), 102).result,
        Ok(VaultResponseBody::Secret { value: None })
    ));
    assert!(matches!(
        service.handle(&cli, request(), 102).result,
        Err(VaultResponseError {
            code: VaultResponseErrorCode::AuthorizationRequired,
            ..
        })
    ));
}

#[test]
fn authorization_batch_preserves_expiry_and_last_request_wins() {
    let (directory, service) = service(100, UnsealLeasePolicy::default());
    let caller = caller();
    let grant = |expires_at| GrantAuthorization {
        caller: &caller,
        target: GrantAuthorizationTarget::Namespace {
            scope: DocumentKind::LocalKeyring,
            namespace: b"personal",
        },
        permissions: &[GrantPermission::Get],
        expires_at,
    };
    service.authorize_batch(&[grant(None)], 100).unwrap();
    // Last request restores the existing lifetime: the whole batch is a no-op.
    service
        .authorize_batch(&[grant(Some(200)), grant(None)], 101)
        .unwrap();
    assert_eq!(authorization_generation(&directory), 1);
    service
        .authorize_batch(&[grant(None), grant(Some(200))], 102)
        .unwrap();
    assert_eq!(authorization_generation(&directory), 2);
    service.authorize_batch(&[grant(Some(200))], 103).unwrap();
    assert_eq!(authorization_generation(&directory), 2);
    let request = || {
        VaultRequest::new(VaultAction::Get {
            namespace: b"personal".to_vec(),
            address: WireSecretAddress::new("token", None),
        })
        .unwrap()
    };
    assert!(matches!(
        // Requests advance the supplied clock while storage work runs. Leave
        // enough time before expiry for a loaded CI runner to finish the read.
        service.handle(&caller, request(), 150).result,
        Ok(VaultResponseBody::Secret { value: None })
    ));
    assert!(matches!(
        service.handle(&caller, request(), 200).result,
        Err(VaultResponseError {
            code: VaultResponseErrorCode::AuthorizationRequired,
            ..
        })
    ));
    service.authorize_batch(&[grant(Some(300))], 201).unwrap();
    assert!(matches!(
        service.handle(&caller, request(), 201).result,
        Ok(VaultResponseBody::Secret { value: None })
    ));
}

#[test]
fn authorization_batch_validation_is_atomic() {
    let (directory, service) = service(100, UnsealLeasePolicy::default());
    let caller = caller();
    let target = GrantAuthorizationTarget::Namespace {
        scope: DocumentKind::LocalKeyring,
        namespace: b"personal",
    };
    let grants = [
        GrantAuthorization {
            caller: &caller,
            target,
            permissions: &[GrantPermission::Get],
            expires_at: None,
        },
        GrantAuthorization {
            caller: &caller,
            target,
            permissions: &[GrantPermission::Put],
            expires_at: Some(100),
        },
    ];
    assert!(matches!(
        service.authorize_batch(&grants, 100),
        Err(VaultError::Expired)
    ));
    assert_eq!(authorization_generation(&directory), 0);
}

fn address() -> WireSecretAddress {
    WireSecretAddress::new("secretspec/demo/default/API_KEY", None)
}

fn project_address(project: &str) -> SecretSpecAddress {
    SecretSpecAddress::convention(project, "default", "API_KEY").unwrap()
}

fn project_key(project: &str, key: &str) -> SecretSpecAddress {
    SecretSpecAddress::convention(project, "default", key).unwrap()
}

#[test]
fn typed_actions_select_semantic_document_kinds() {
    let actions = [
        VaultAction::GetCache {
            project: "demo".to_owned(),
            address: project_address("demo"),
        },
        VaultAction::PutCache {
            project: "demo".to_owned(),
            address: project_address("demo"),
            value: WireSecret::new(vec![]).unwrap(),
            evict_at: None,
        },
        VaultAction::DeleteCache {
            project: "demo".to_owned(),
            address: project_address("demo"),
        },
        VaultAction::ClearCache {
            project: "demo".to_owned(),
        },
        VaultAction::SealCache {
            project: "demo".to_owned(),
        },
    ];

    for action in actions {
        let ScopedAction { action, scope } = scope_action(action);
        assert_eq!(scope, DocumentKind::SecretSpecProviderCache);
        assert!(matches!(
            action,
            VaultAction::GetCache { .. }
                | VaultAction::PutCache { .. }
                | VaultAction::DeleteCache { .. }
                | VaultAction::ClearCache { .. }
                | VaultAction::SealCache { .. }
        ));
    }
    assert_eq!(
        scope_action(VaultAction::Status).scope,
        DocumentKind::LocalKeyring
    );
}

/// The vault's own helper processes are identified by their executable
/// digest. Restarting the same build must not write a generation, and an
/// upgraded build must take the namespace over from the build it replaces.
#[cfg(all(feature = "secret-service-host", target_os = "linux"))]
#[test]
fn helper_process_grants_are_exclusive_and_free_when_unchanged() {
    use super::super::grant::GRANT_DOCUMENT_NAMESPACE;

    const SECRET_SERVICE_NAMESPACE: &[u8] = b"factorseal/secret-service/v1";

    let (_directory, service) = service(100, UnsealLeasePolicy::default());
    let build = |digest: [u8; 32]| {
        CallerIdentity::new(
            CallerPlatform::Linux,
            "uid:1000",
            "/usr/bin/factorseal",
            digest,
            None,
        )
        .unwrap()
    };
    let old_build = build([1; 32]);
    let new_build = build([2; 32]);
    let permissions = [GrantPermission::Get, GrantPermission::Put];
    let authorization_history = || {
        let state = service.state.lock_live(Instant::now()).unwrap();
        state
            .store()
            .list_history(
                DocumentKind::Authorization,
                GRANT_DOCUMENT_NAMESPACE,
                None,
                None,
                MAX_HISTORY_PAGE_SIZE,
            )
            .unwrap()
            .items
            .len()
    };
    let get = |caller: &CallerIdentity, now: u64| {
        service.handle(
            caller,
            VaultRequest::new(VaultAction::Get {
                namespace: SECRET_SERVICE_NAMESPACE.to_vec(),
                address: WireSecretAddress::new("application/dev.factorseal.Test", None),
            })
            .unwrap(),
            now,
        )
    };

    service
        .authorize_secret_service_namespace(&old_build, SECRET_SERVICE_NAMESPACE, permissions, 100)
        .unwrap();
    let after_first_start = authorization_history();
    assert!(after_first_start > 0);
    assert!(matches!(
        get(&old_build, 100).result,
        Ok(VaultResponseBody::Secret { value: None })
    ));

    service
        .authorize_secret_service_namespace(&old_build, SECRET_SERVICE_NAMESPACE, permissions, 101)
        .unwrap();
    assert_eq!(authorization_history(), after_first_start);

    service
        .authorize_secret_service_namespace(&new_build, SECRET_SERVICE_NAMESPACE, permissions, 102)
        .unwrap();
    assert!(matches!(
        get(&new_build, 102).result,
        Ok(VaultResponseBody::Secret { value: None })
    ));
    assert!(matches!(
        get(&old_build, 102).result,
        Err(VaultResponseError {
            code: VaultResponseErrorCode::AuthorizationRequired,
            ..
        })
    ));
}

#[test]
fn eviction_deadline_may_be_immediate_but_not_in_the_past() {
    assert!(validate_evict_at(None, 100).is_ok());
    assert!(validate_evict_at(Some(100), 100).is_ok());
    assert!(matches!(
        validate_evict_at(Some(99), 100),
        Err(VaultError::Expired)
    ));
}

#[test]
fn durable_project_documents_are_partitioned_and_kind_authorized() {
    let (_directory, service) = service(100, UnsealLeasePolicy::default());
    let caller = caller();
    service
        .authorize_document_kind(
            &caller,
            DocumentKind::SecretSpecProject,
            [GrantPermission::Get, GrantPermission::Put],
            None,
            100,
        )
        .unwrap();
    let stored = service.handle(
        &caller,
        VaultRequest::new(VaultAction::PutProject {
            project: "demo".to_owned(),
            address: project_address("demo"),
            value: WireSecret::new(b"secret".to_vec()).unwrap(),
        })
        .unwrap(),
        101,
    );
    assert!(matches!(stored.result, Ok(VaultResponseBody::Stored)));

    let other = service.handle(
        &caller,
        VaultRequest::new(VaultAction::GetProject {
            project: "other".to_owned(),
            address: project_address("other"),
        })
        .unwrap(),
        102,
    );
    assert!(matches!(
        other.result,
        Ok(VaultResponseBody::Secret { value: None })
    ));
}

#[test]
#[allow(clippy::too_many_lines)]
fn project_metadata_listing_is_paginated_value_free_and_separately_authorized() {
    let (_directory, service) = service(100, UnsealLeasePolicy::default());
    let writer = caller();
    service
        .authorize_document_kind(
            &writer,
            DocumentKind::SecretSpecProject,
            [GrantPermission::Put],
            None,
            100,
        )
        .unwrap();
    let native = SecretSpecAddress::native(SecretSpecCoordinates {
        item: "database".to_owned(),
        field: Some("password".to_owned()),
        vault: Some("production".to_owned()),
        section: Some("credentials".to_owned()),
        version: Some("2".to_owned()),
    })
    .unwrap();
    for (project, address, value) in [
        (
            "zeta",
            project_key("zeta", "TOKEN"),
            b"zeta-secret".as_slice(),
        ),
        ("alpha", project_key("alpha", "TOKEN"), b"alpha-secret"),
        ("alpha", native.clone(), b"native-secret"),
    ] {
        let response = service.handle(
            &writer,
            VaultRequest::new(VaultAction::PutProject {
                project: project.to_owned(),
                address,
                value: WireSecret::new(value.to_vec()).unwrap(),
            })
            .unwrap(),
            101,
        );
        assert!(matches!(response.result, Ok(VaultResponseBody::Stored)));
    }

    let browser = CallerIdentity::new(
        CallerPlatform::Linux,
        "uid:1000",
        "dev.factorseal.ui",
        [11; 32],
        None,
    )
    .unwrap();
    service
        .authorize_document_kind(
            &browser,
            DocumentKind::SecretSpecProject,
            [GrantPermission::List],
            None,
            101,
        )
        .unwrap();

    let first = service.handle(
        &browser,
        VaultRequest::new(VaultAction::ListProjects {
            cursor: None,
            limit: 1,
        })
        .unwrap(),
        102,
    );
    let Ok(VaultResponseBody::Projects {
        projects,
        next_cursor: Some(cursor),
    }) = first.result
    else {
        panic!("expected the first project page");
    };
    assert_eq!(projects, ["alpha"]);
    let second = service.handle(
        &browser,
        VaultRequest::new(VaultAction::ListProjects {
            cursor: Some(cursor),
            limit: 1,
        })
        .unwrap(),
        103,
    );
    assert!(matches!(
        second.result,
        Ok(VaultResponseBody::Projects {
            projects,
            next_cursor: None,
        }) if projects == ["zeta"]
    ));

    let mut addresses = Vec::new();
    let mut cursor = None;
    loop {
        let response = service.handle(
            &browser,
            VaultRequest::new(VaultAction::ListProjectAddresses {
                project: "alpha".to_owned(),
                cursor,
                limit: 1,
            })
            .unwrap(),
            104,
        );
        let encoded = response.encode().unwrap();
        assert!(
            !encoded
                .windows(b"alpha-secret".len())
                .any(|part| part == b"alpha-secret")
        );
        assert!(
            !encoded
                .windows(b"native-secret".len())
                .any(|part| part == b"native-secret")
        );
        let Ok(VaultResponseBody::ProjectAddresses {
            addresses: page,
            next_cursor,
        }) = response.result
        else {
            panic!("expected an address page");
        };
        addresses.extend(page);
        cursor = next_cursor;
        if cursor.is_none() {
            break;
        }
    }
    assert_eq!(addresses.len(), 2);
    assert!(addresses.contains(&project_key("alpha", "TOKEN")));
    assert!(addresses.contains(&native));

    let value_read = service.handle(
        &browser,
        VaultRequest::new(VaultAction::GetProject {
            project: "alpha".to_owned(),
            address: project_key("alpha", "TOKEN"),
        })
        .unwrap(),
        105,
    );
    assert_eq!(
        value_read.result.unwrap_err().code,
        VaultResponseErrorCode::AuthorizationRequired
    );

    let cache_browser = CallerIdentity::new(
        CallerPlatform::Linux,
        "uid:1000",
        "dev.factorseal.cache-ui",
        [12; 32],
        None,
    )
    .unwrap();
    service
        .authorize_document_kind(
            &cache_browser,
            DocumentKind::SecretSpecProviderCache,
            [GrantPermission::List],
            None,
            105,
        )
        .unwrap();
    let isolated = service.handle(
        &cache_browser,
        VaultRequest::new(VaultAction::ListProjects {
            cursor: None,
            limit: 1,
        })
        .unwrap(),
        106,
    );
    assert_eq!(
        isolated.result.unwrap_err().code,
        VaultResponseErrorCode::AuthorizationRequired
    );
}

#[test]
fn vault_inventory_is_value_free_paginated_and_permission_manager_only() {
    let (_directory, service) = service(100, UnsealLeasePolicy::default());
    let manager = caller();
    service
        .authorize_document_kind(
            &manager,
            DocumentKind::LocalKeyring,
            [GrantPermission::Put],
            None,
            100,
        )
        .unwrap();
    service
        .authorize_document_kind(
            &manager,
            DocumentKind::SecretSpecProject,
            [GrantPermission::Put],
            None,
            100,
        )
        .unwrap();
    service.authorize_permission_manager(&manager, 100).unwrap();
    for action in [
        VaultAction::Put {
            namespace: b"application".to_vec(),
            address: WireSecretAddress::new("account", Some("password".to_owned())),
            value: WireSecret::new(b"local-secret-value".to_vec()).unwrap(),
            evict_at: None,
        },
        VaultAction::PutProject {
            project: "demo".to_owned(),
            address: project_key("demo", "TOKEN"),
            value: WireSecret::new(b"project-secret-value".to_vec()).unwrap(),
        },
    ] {
        assert!(matches!(
            service
                .handle(&manager, VaultRequest::new(action).unwrap(), 101)
                .result,
            Ok(VaultResponseBody::Stored)
        ));
    }

    let unauthorized = CallerIdentity::new(
        CallerPlatform::Linux,
        "uid:1000",
        "dev.factorseal.untrusted",
        [19; 32],
        None,
    )
    .unwrap();
    let denied = service.handle(
        &unauthorized,
        VaultRequest::new(VaultAction::ListVaultEntries {
            cursor: None,
            limit: 1,
        })
        .unwrap(),
        102,
    );
    assert_eq!(
        denied.result.unwrap_err().code,
        VaultResponseErrorCode::AuthorizationRequired
    );

    let mut entries = Vec::new();
    let mut cursor = None;
    loop {
        let response = service.handle(
            &manager,
            VaultRequest::new(VaultAction::ListVaultEntries { cursor, limit: 1 }).unwrap(),
            103,
        );
        let encoded = response.encode().unwrap();
        for secret in [b"local-secret-value".as_slice(), b"project-secret-value"] {
            assert!(!encoded.windows(secret.len()).any(|part| part == secret));
        }
        let Ok(VaultResponseBody::VaultEntries {
            entries: page,
            next_cursor,
        }) = response.result
        else {
            panic!("expected a vault inventory page");
        };
        entries.extend(page);
        cursor = next_cursor;
        if cursor.is_none() {
            break;
        }
    }
    assert_eq!(entries.len(), 2);
    assert!(
        entries
            .iter()
            .any(|entry| entry.document_kind == DocumentKind::LocalKeyring)
    );
    assert!(entries.iter().any(|entry| {
        entry.document_kind == DocumentKind::SecretSpecProject
            && entry.partition == b"demo"
            && entry.address.as_secret_spec() == Some(&project_key("demo", "TOKEN"))
    }));
}

#[test]
fn personal_import_addresses_identity_and_ignores_supplied_display_metadata() {
    use crate::personal::{
        PERSONAL_SECRET_NAMESPACE, PersonalField, PersonalFieldType, PersonalSecret,
    };

    let (_directory, service) = service(100, UnsealLeasePolicy::default());
    let manager = caller();
    service.authorize_permission_manager(&manager, 100).unwrap();
    let mut item = PersonalSecret::generic("Original title".into(), "secret".into());
    item.sections[0].fields.push(PersonalField::new(
        "username",
        "Username",
        PersonalFieldType::Text,
        "alice",
    ));
    item.sections[0].fields.push(PersonalField::new(
        "url-0",
        "Website",
        PersonalFieldType::Url,
        "https://github.com/login",
    ));
    item.kind = crate::personal::PersonalSecretKind::Login;
    let source = VaultEntryMetadata {
        access_project: None,
        display_name: Some("untrusted title".into()),
        display_type: Some("untrusted type".into()),
        display_username: Some("untrusted user".into()),
        display_website: Some("untrusted.example.com".into()),
        updated_at: Some(u64::MAX),
        favorite: true,
        document_kind: DocumentKind::LocalKeyring,
        partition: PERSONAL_SECRET_NAMESPACE.to_vec(),
        address: SecretAddress::new("legacy title address", None).unwrap(),
    };
    for (title, replace, expected) in [
        ("Original title", false, VaultEntryImportStatus::Added),
        ("Renamed", false, VaultEntryImportStatus::KeptExisting),
        ("Renamed", true, VaultEntryImportStatus::Replaced),
    ] {
        item.title = title.into();
        let response = service.handle(
            &manager,
            VaultRequest::new(VaultAction::ImportVaultEntry {
                entry: source.clone(),
                value: WireSecret::new(item.encode().unwrap().to_vec()).unwrap(),
                evict_at: None,
                replace_existing: replace,
                expected_version: None,
            })
            .unwrap(),
            101,
        );
        assert!(
            matches!(response.result, Ok(VaultResponseBody::VaultEntryImported { status }) if status == expected)
        );
    }
    assert_import_version_is_checked(&service, &manager, &item, &source);
    let response = service.handle(
        &manager,
        VaultRequest::new(VaultAction::ListVaultEntries {
            cursor: None,
            limit: 8,
        })
        .unwrap(),
        102,
    );
    let VaultResponseBody::VaultEntries { entries, .. } = response.result.unwrap() else {
        panic!()
    };
    assert_eq!(entries.len(), 1);
    assert_eq!(
        entries[0].address.as_local(),
        Some((item.id.as_str(), None))
    );
    assert_eq!(entries[0].display_name.as_deref(), Some("Renamed"));
    assert_eq!(entries[0].display_type.as_deref(), Some(item.kind.label()));
    assert_eq!(entries[0].display_username.as_deref(), Some("alice"));
    assert_eq!(entries[0].display_website.as_deref(), Some("github.com"));
    assert_eq!(entries[0].updated_at, Some(101));
    assert!(!entries[0].favorite);
    let response = service.handle(
        &manager,
        VaultRequest::new(VaultAction::ExportVaultEntry {
            entry: entries[0].clone(),
        })
        .unwrap(),
        103,
    );
    let VaultResponseBody::VaultEntrySecret { value, .. } = response.result.unwrap() else {
        panic!()
    };
    assert_eq!(
        PersonalSecret::decode_current(value.expose()).unwrap(),
        item
    );
}

#[test]
fn portable_entry_transfer_is_manager_only_and_honors_conflict_policy() {
    let (_directory, service) = service(100, UnsealLeasePolicy::default());
    let manager = caller();
    service
        .authorize_document_kind(
            &manager,
            DocumentKind::LocalKeyring,
            [GrantPermission::Put],
            None,
            100,
        )
        .unwrap();
    service.authorize_permission_manager(&manager, 100).unwrap();
    let source = VaultEntryMetadata {
        access_project: None,
        display_name: None,
        display_type: None,
        display_username: None,
        display_website: None,
        updated_at: None,
        favorite: false,
        document_kind: DocumentKind::LocalKeyring,
        partition: b"portable-entry-test".to_vec(),
        address: SecretAddress::new("source", None).unwrap(),
    };
    assert!(matches!(
        service
            .handle(
                &manager,
                VaultRequest::new(VaultAction::ImportVaultEntry {
                    entry: source.clone(),
                    value: WireSecret::new(b"first".to_vec()).unwrap(),
                    evict_at: None,
                    replace_existing: false,
                    expected_version: None,
                })
                .unwrap(),
                101,
            )
            .result,
        Ok(VaultResponseBody::VaultEntryImported {
            status: VaultEntryImportStatus::Added
        })
    ));

    let exported = service.handle(
        &manager,
        VaultRequest::new(VaultAction::ExportVaultEntry {
            entry: source.clone(),
        })
        .unwrap(),
        102,
    );
    let Ok(VaultResponseBody::VaultEntrySecret { value, .. }) = exported.result else {
        panic!("expected an exported vault entry");
    };
    assert_eq!(value.expose(), b"first");

    let untrusted = CallerIdentity::new(
        CallerPlatform::Linux,
        "uid:1000",
        "dev.factorseal.untrusted",
        [29; 32],
        None,
    )
    .unwrap();
    let denied = service.handle(
        &untrusted,
        VaultRequest::new(VaultAction::ExportVaultEntry {
            entry: source.clone(),
        })
        .unwrap(),
        103,
    );
    assert_eq!(
        denied.result.unwrap_err().code,
        VaultResponseErrorCode::AuthorizationRequired
    );

    for (replace_existing, expected) in [
        (false, VaultEntryImportStatus::KeptExisting),
        (true, VaultEntryImportStatus::Replaced),
    ] {
        let response = service.handle(
            &manager,
            VaultRequest::new(VaultAction::ImportVaultEntry {
                entry: source.clone(),
                value: WireSecret::new(b"second".to_vec()).unwrap(),
                evict_at: None,
                replace_existing,
                expected_version: None,
            })
            .unwrap(),
            104,
        );
        assert!(matches!(
            response.result,
            Ok(VaultResponseBody::VaultEntryImported { status }) if status == expected
        ));
    }
}

#[test]
fn list_requests_are_bounded_and_maximum_pages_fit_the_wire_limit() {
    for limit in [0, MAX_LIST_PAGE_SIZE + 1] {
        assert!(
            VaultRequest::new(VaultAction::ListProjects {
                cursor: None,
                limit,
            })
            .unwrap()
            .encode()
            .is_err()
        );
    }
    assert!(
        VaultRequest::new(VaultAction::ListProjectAddresses {
            project: "demo".to_owned(),
            cursor: Some("not-a-digest".to_owned()),
            limit: 1,
        })
        .unwrap()
        .encode()
        .is_err()
    );
    assert!(
        VaultRequest::new(VaultAction::ListVaultEntries {
            cursor: Some("not-a-digest".to_owned()),
            limit: 1,
        })
        .unwrap()
        .encode()
        .is_err()
    );

    let component = "\u{1}".repeat(4 * 1024);
    let address = SecretSpecAddress::native(SecretSpecCoordinates {
        item: component.clone(),
        field: Some(component.clone()),
        vault: Some(component.clone()),
        section: Some(component.clone()),
        version: Some(component),
    })
    .unwrap();
    let response = VaultResponse::success(
        RequestId::from_bytes([31; REQUEST_ID_BYTES]),
        VaultResponseBody::ProjectAddresses {
            addresses: vec![address.clone(); usize::from(MAX_LIST_PAGE_SIZE)],
            next_cursor: Some("A".repeat(43)),
        },
    );
    let encoded = response.encode().unwrap();
    assert!(encoded.len() <= MAX_MESSAGE_BYTES);

    for limit in [0, MAX_HISTORY_PAGE_SIZE + 1] {
        assert!(
            VaultRequest::new(VaultAction::ListProjectHistory {
                project: "demo".to_owned(),
                address: None,
                cursor: None,
                limit,
            })
            .unwrap()
            .encode()
            .is_err()
        );
    }
    let identity = "\u{1}".repeat(4 * 1024);
    let declared = "\u{1}".repeat(512);
    let principal = CallerIdentity::new(
        CallerPlatform::Linux,
        identity.clone(),
        identity.clone(),
        [255; 32],
        Some(identity),
    )
    .unwrap();
    // The base directory must be absolute on every platform; only its bounded
    // length matters here.
    let base_dir = std::env::temp_dir().join(&declared).display().to_string();
    let context = VaultApplicationContext::new(
        Some(declared.clone()),
        Some(declared.clone()),
        Some(base_dir),
        Some(declared),
    )
    .unwrap();
    let worst = HistoryEntry {
        version: HistoryEntry::CURRENT_VERSION,
        seq: u64::MAX,
        at: u64::MAX,
        operation: HistoryOperation::Put { changed: true },
        address: SecretAddress::secret_spec(address).unwrap(),
        version_id: Some(VersionId::from_bytes([255; 16])),
        previous_version_id: Some(VersionId::from_bytes([255; 16])),
        evict_at: Some(u64::MAX),
        provenance: Provenance::caller(&principal, Some(&context)),
        device_key_id: DeviceKeyId::from_bytes([255; 32]),
    };
    let response = VaultResponse::success(
        RequestId::from_bytes([32; REQUEST_ID_BYTES]),
        VaultResponseBody::History {
            entries: vec![worst; usize::from(MAX_HISTORY_PAGE_SIZE)],
            next_cursor: Some(u64::MAX),
        },
    );
    let encoded = response.encode().unwrap();
    assert!(encoded.len() <= MAX_MESSAGE_BYTES);
}

/// The kind-wide check used to build a namespace target from a fixed
/// sentinel string, so a namespace grant on that literal would have satisfied
/// it. Only a grant on the whole kind may.
#[test]
fn kind_wide_listing_accepts_only_a_kind_wide_grant() {
    let (_directory, service) = service(100, UnsealLeasePolicy::default());
    let browser = caller();
    {
        let state = service.state.lock_live(Instant::now()).unwrap();
        store_grant(
            state.store(),
            &browser,
            GrantTarget::Namespace {
                scope: DocumentKind::SecretSpecProject,
                namespace: b"factorseal/document-kind/v1",
            },
            [GrantPermission::List],
            None,
            100,
        )
        .unwrap();
    }
    let list = || {
        service.handle(
            &browser,
            VaultRequest::new(VaultAction::ListProjects {
                cursor: None,
                limit: 1,
            })
            .unwrap(),
            101,
        )
    };
    assert!(matches!(
        list().result,
        Err(VaultResponseError {
            code: VaultResponseErrorCode::AuthorizationRequired,
            ..
        })
    ));

    service
        .authorize_document_kind(
            &browser,
            DocumentKind::SecretSpecProject,
            [GrantPermission::List],
            None,
            101,
        )
        .unwrap();
    assert!(matches!(
        list().result,
        Ok(VaultResponseBody::Projects { .. })
    ));
}

/// An expired grant record may already have been swept when the user revokes
/// the permission. Revocation still removes the registry entry, and expired
/// entries are pruned whenever the registry is written.
#[test]
fn revoking_an_expired_permission_cleans_the_registry() {
    let (_directory, service) = service(100, UnsealLeasePolicy::default());
    let principal = caller();
    let provenance = Provenance::service(ServiceReason::GrantStorage);
    let permission = |id: &str, expires_at: Option<u64>| Permission {
        target: None,
        id: id.to_owned(),
        scope: None,
        operation: PermissionOperation::Get,
        principal: PermissionPrincipal::from(&principal),
        application: VaultApplicationContext::new(Some("demo".to_owned()), None, None, None)
            .unwrap(),
        state: PermissionState::Granted {
            granted_at: 100,
            expires_at,
            single_use: false,
        },
    };
    let state = service.state.lock_live(Instant::now()).unwrap();
    let store = state.store();
    for (id, expires_at) in [("prm_short", Some(150)), ("prm_long", None)] {
        promote_permission(
            store,
            &principal,
            GrantTarget::Project {
                base_dir: None,
                scope: DocumentKind::SecretSpecProviderCache,
                namespace: b"demo",
                project: "demo",
            },
            GrantPermission::Get,
            permission(id, expires_at),
            100,
            &provenance,
        )
        .unwrap();
    }
    assert_eq!(list_granted_permissions(store, 100).unwrap().len(), 2);
    assert!(
        list_granted_permissions(store, 100)
            .unwrap()
            .iter()
            .all(|permission| permission.scope == Some(DocumentKind::SecretSpecProviderCache))
    );
    assert_eq!(list_granted_permissions(store, 150).unwrap().len(), 1);

    revoke_permission(store, "prm_short", 160, &provenance).unwrap();
    assert!(revoke_permission(store, "prm_short", 161, &provenance).is_err());
    revoke_permission(store, "prm_long", 162, &provenance).unwrap();
    assert_eq!(
        list_granted_permissions(store, 162).unwrap(),
        [] as [crate::vault::protocol::wire::Permission; 0]
    );
}

#[test]
#[allow(clippy::too_many_lines)]
fn project_history_is_paginated_value_free_and_separately_authorized() {
    let (_directory, service) = service(100, UnsealLeasePolicy::default());
    let writer = caller();
    service
        .authorize_document_kind(
            &writer,
            DocumentKind::SecretSpecProject,
            [GrantPermission::Put, GrantPermission::Delete],
            None,
            100,
        )
        .unwrap();
    let token = project_key("alpha", "TOKEN");
    let other = project_key("alpha", "OTHER");
    for (now, action) in [
        (
            101,
            VaultAction::PutProject {
                project: "alpha".to_owned(),
                address: token.clone(),
                value: WireSecret::new(b"first-secret-value".to_vec()).unwrap(),
            },
        ),
        (
            102,
            VaultAction::PutProject {
                project: "alpha".to_owned(),
                address: token.clone(),
                value: WireSecret::new(b"second-secret-value".to_vec()).unwrap(),
            },
        ),
        (
            103,
            VaultAction::DeleteProject {
                project: "alpha".to_owned(),
                address: token.clone(),
            },
        ),
    ] {
        let response = service.handle(&writer, VaultRequest::new(action).unwrap(), now);
        assert!(response.result.is_ok(), "{:?}", response.result);
    }

    let history = |caller: &CallerIdentity, address: Option<SecretSpecAddress>, cursor, limit| {
        service.handle(
            caller,
            VaultRequest::new(VaultAction::ListProjectHistory {
                project: "alpha".to_owned(),
                address,
                cursor,
                limit,
            })
            .unwrap(),
            104,
        )
    };

    // A put grant does not authorize listing history, and neither does an
    // unrelated caller.
    let browser = CallerIdentity::new(
        CallerPlatform::Linux,
        "uid:1000",
        "dev.factorseal.ui",
        [11; 32],
        None,
    )
    .unwrap();
    for caller in [&writer, &browser] {
        let response = history(caller, None, None, 2);
        assert!(matches!(
            response.result,
            Err(VaultResponseError {
                code: VaultResponseErrorCode::AuthorizationRequired,
                ..
            })
        ));
    }
    service
        .authorize_document_kind(
            &browser,
            DocumentKind::SecretSpecProject,
            [GrantPermission::List],
            None,
            104,
        )
        .unwrap();

    let first = history(&browser, None, None, 2);
    let encoded = first.encode().unwrap();
    for needle in [
        b"first-secret-value".as_slice(),
        b"second-secret-value",
        b"Zmlyc3Qtc2VjcmV0",
        b"c2Vjb25kLXNlY3JldA",
    ] {
        assert!(
            !encoded.windows(needle.len()).any(|window| window == needle),
            "history response carried a value"
        );
    }
    let Ok(VaultResponseBody::History {
        entries,
        next_cursor,
    }) = first.result
    else {
        panic!("expected a history page");
    };
    assert_eq!(next_cursor, Some(1));
    assert_eq!(entries.len(), 2);
    assert_eq!(entries[0].seq, 2);
    // Provenance uses execution time, which can advance while awaiting grant
    // and storage work. It must never predate the caller's entry sample.
    assert!(entries[0].at >= 103);
    assert_eq!(entries[0].operation, HistoryOperation::Delete);
    assert_eq!(entries[1].seq, 1);
    assert_eq!(
        entries[1].operation,
        HistoryOperation::Put { changed: true }
    );
    assert_eq!(entries[0].previous_version_id, entries[1].version_id);
    // Another application's identity is withheld from a reader that only
    // holds a list grant.
    assert!(entries.iter().all(|entry| {
        entry.address == SecretAddress::secret_spec(token.clone()).unwrap()
            && entry.provenance == Provenance::Redacted
    }));

    let Ok(VaultResponseBody::History {
        entries,
        next_cursor,
    }) = history(&browser, None, Some(1), 2).result
    else {
        panic!("expected the last history page");
    };
    assert!(next_cursor.is_none());
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].seq, 0);
    assert!(entries[0].at >= 101);
    assert!(entries[0].previous_version_id.is_none());

    let Ok(VaultResponseBody::History { entries, .. }) =
        history(&browser, Some(other), None, 4).result
    else {
        panic!("expected an empty filtered page");
    };
    assert_eq!(entries, [] as [crate::vault::history::HistoryEntry; 0]);

    // The writer sees its own entries in full, and a permission manager sees
    // every principal, as it does through `ListPermissions`.
    let full = Provenance::Caller {
        principal: PermissionPrincipal::from(&writer),
        application: None,
    };
    service
        .authorize_document_kind(
            &writer,
            DocumentKind::SecretSpecProject,
            [GrantPermission::List],
            None,
            104,
        )
        .unwrap();
    let Ok(VaultResponseBody::History { entries, .. }) = history(&writer, None, None, 4).result
    else {
        panic!("expected the writer's history page");
    };
    assert_eq!(entries.len(), 3);
    assert!(entries.iter().all(|entry| entry.provenance == full));

    service.authorize_permission_manager(&browser, 104).unwrap();
    let Ok(VaultResponseBody::History { entries, .. }) = history(&browser, None, None, 4).result
    else {
        panic!("expected the manager's history page");
    };
    assert_eq!(entries.len(), 3);
    assert!(entries.iter().all(|entry| entry.provenance == full));
}

#[test]
fn request_round_trip_is_versioned_and_bounded() {
    let application = VaultApplicationContext::new(
        Some("demo".to_owned()),
        Some("production".to_owned()),
        Some(
            std::env::current_dir()
                .unwrap()
                .to_string_lossy()
                .into_owned(),
        ),
        Some("deploy".to_owned()),
    )
    .unwrap();
    let request = VaultRequest::new_with_application(
        VaultAction::Mutate {
            namespace: b"secretspec".to_vec(),
            mutations: vec![VaultMutation::Put {
                address: address(),
                value: WireSecret::new(b"secret".to_vec()).unwrap(),
                evict_at: None,
            }],
        },
        application.clone(),
    )
    .unwrap();
    let bytes = request.encode().unwrap();
    let decoded = VaultRequest::decode(&bytes).unwrap();
    assert_eq!(decoded.request_id(), request.request_id());
    assert_eq!(decoded.application(), Some(&application));
    assert!(matches!(decoded.action, VaultAction::Mutate { .. }));
    assert!(VaultRequest::decode(&vec![0; MAX_MESSAGE_BYTES + 1]).is_err());
}

#[test]
fn application_context_is_bounded_and_requires_an_absolute_base_directory() {
    assert!(
        VaultApplicationContext::new(Some(String::new()), Some("default".to_owned()), None, None,)
            .is_err()
    );
    assert!(
        VaultApplicationContext::new(
            Some("demo".to_owned()),
            Some("default".to_owned()),
            Some("relative/path".to_owned()),
            None,
        )
        .is_err()
    );
    let with_chain = |chain: Vec<String>| {
        VaultApplicationContext::new(Some("demo".to_owned()), None, None, None)
            .unwrap()
            .with_declared_launch_chain(chain)
    };
    assert!(with_chain(vec!["secretspec".to_owned(); 4]).is_ok());
    assert!(with_chain(vec!["secretspec".to_owned(); 5]).is_err());
    assert!(with_chain(vec![String::new()]).is_err());
    assert!(with_chain(vec!["x".repeat(4 * 1024 + 1)]).is_err());
}

#[test]
#[allow(clippy::too_many_lines)]
fn approval_is_entry_scoped_and_requires_a_vault_signature() {
    let (directory, service) = service(100, UnsealLeasePolicy::default());
    let provider = caller();
    let application = |project: &str| {
        VaultApplicationContext::new(
            Some(project.to_owned()),
            Some("production".to_owned()),
            Some(format!(
                "{}/projects/first",
                if cfg!(windows) { "C:" } else { "" }
            )),
            Some("deploy".to_owned()),
        )
        .unwrap()
    };
    let get_scoped = |project: &str, address_project: &str| {
        VaultRequest::new_with_application(
            VaultAction::GetCache {
                project: address_project.to_owned(),
                address: project_address(address_project),
            },
            application(project),
        )
        .unwrap()
    };
    let get = |project: &str| get_scoped(project, project);

    // Authorization advances the entry timestamp while a request runs. Even
    // a short request can cross a wall-clock second under parallel test load.
    let denied_started = Instant::now();
    let denied = service.handle(&provider, get("demo"), 101);
    let denied_elapsed = denied_started.elapsed().as_secs() + 1;
    let interaction = denied.result.unwrap_err().interaction.unwrap();
    assert!(interaction.id.starts_with("prm_"));
    assert!((101..=101 + denied_elapsed).contains(&(interaction.expires_at - 7 * 24 * 60 * 60)));

    let repeated = service.handle(&provider, get("demo"), 201);
    let refreshed = repeated.result.unwrap_err().interaction.unwrap();
    assert_eq!(refreshed.id, interaction.id);
    assert_eq!(refreshed.expires_at, interaction.expires_at);

    let pending = service.handle(
        &provider,
        VaultRequest::new(VaultAction::WaitPermission {
            id: interaction.id.clone(),
            timeout_ms: 1,
        })
        .unwrap(),
        201,
    );
    assert!(matches!(
        pending.result,
        Ok(VaultResponseBody::PermissionWait {
            status: PermissionWaitStatus::Pending
        })
    ));
    let stranger = CallerIdentity::new(
        CallerPlatform::Linux,
        "uid:1000",
        "dev.factorseal.other-provider",
        [8; 32],
        None,
    )
    .unwrap();
    assert!(
        service
            .handle(
                &stranger,
                VaultRequest::new(VaultAction::WaitPermission {
                    id: interaction.id.clone(),
                    timeout_ms: 1,
                })
                .unwrap(),
                201,
            )
            .result
            .is_err(),
        "a caller must not observe another principal's permission"
    );

    let manager = CallerIdentity::new(
        CallerPlatform::Linux,
        "uid:1000",
        "dev.factorseal.cli",
        [9; 32],
        None,
    )
    .unwrap();
    service.authorize_permission_manager(&manager, 101).unwrap();
    let listed = service.handle(
        &manager,
        VaultRequest::new(VaultAction::ListPermissions).unwrap(),
        202,
    );
    let Ok(VaultResponseBody::Permissions { permissions, .. }) = listed.result else {
        panic!("expected pending approvals");
    };
    assert_eq!(permissions.len(), 1);
    assert_eq!(permissions[0].application.reason.as_deref(), Some("deploy"));
    assert_eq!(
        permissions[0].principal.application_id,
        provider.application_id()
    );
    assert_eq!(
        permissions[0].principal.executable_digest,
        *provider.executable_digest()
    );

    let root = directory.path().join("factorseal");
    let unsealed = Vault::unseal_for_test(&root).unwrap();
    let PermissionState::Pending { challenge, .. } = &permissions[0].state else {
        panic!("expected pending permission");
    };
    let signature = unsealed
        .sign_permission_challenge(&permissions[0].id, challenge, Some(60 * 60))
        .unwrap();
    let duration_tampered = service.handle(
        &manager,
        VaultRequest::new(VaultAction::ApprovePermission {
            id: permissions[0].id.clone(),
            signature: signature.clone(),
            duration_seconds: None,
            single_use: false,
        })
        .unwrap(),
        203,
    );
    assert!(duration_tampered.result.is_err());
    let approved_started = Instant::now();
    let approved = service.handle(
        &manager,
        VaultRequest::new(VaultAction::ApprovePermission {
            id: permissions[0].id.clone(),
            signature,
            duration_seconds: Some(60 * 60),
            single_use: false,
        })
        .unwrap(),
        204,
    );
    let approved_elapsed = approved_started.elapsed().as_secs() + 1;
    assert!(matches!(
        approved.result,
        Ok(VaultResponseBody::PermissionChanged {
            status: PermissionChange::Granted
        })
    ));
    let granted = service.handle(
        &provider,
        VaultRequest::new(VaultAction::WaitPermission {
            id: interaction.id.clone(),
            timeout_ms: 1,
        })
        .unwrap(),
        204,
    );
    assert!(matches!(
        granted.result,
        Ok(VaultResponseBody::PermissionWait {
            status: PermissionWaitStatus::Granted
        })
    ));
    assert!(matches!(
        service.handle(&provider, get("demo"), 205).result,
        Ok(VaultResponseBody::Secret { value: None })
    ));
    let permissions = service.handle(
        &manager,
        VaultRequest::new(VaultAction::ListPermissions).unwrap(),
        206,
    );
    let Ok(VaultResponseBody::Permissions { permissions, .. }) = permissions.result else {
        panic!("expected granted permission");
    };
    assert_eq!(permissions.len(), 1);
    assert_eq!(permissions[0].id, interaction.id);
    assert!(
        matches!(permissions[0].target.as_deref(), Some(crate::PermissionTarget::ProjectEntry { namespace, project, .. }) if namespace == b"demo" && project == "demo")
    );
    let PermissionState::Granted {
        granted_at,
        expires_at: Some(deadline),
        single_use: false,
    } = permissions[0].state
    else {
        panic!("expected a time-bounded grant");
    };
    assert!((204..=204 + approved_elapsed).contains(&granted_at));
    assert_eq!(deadline, granted_at + 60 * 60);
    for (profile, key) in [("default", "OTHER"), ("other-profile", "API_KEY")] {
        let denied = service.handle(
            &provider,
            VaultRequest::new_with_application(
                VaultAction::GetCache {
                    project: "demo".into(),
                    address: SecretSpecAddress::convention("demo", profile, key).unwrap(),
                },
                application("demo"),
            )
            .unwrap(),
            206,
        );
        let request = denied
            .result
            .unwrap_err()
            .interaction
            .expect("another entry needs its own approval");
        assert_ne!(request.id, interaction.id);
    }

    assert!(
        service
            .handle(&provider, get("other-project"), 207)
            .result
            .unwrap_err()
            .interaction
            .is_some()
    );
    let second = format!("{}/projects/second", if cfg!(windows) { "C:" } else { "" });
    for folder in [Some(second), None] {
        let mut context = application("demo");
        context.base_dir = folder;
        let result = service.handle(
            &provider,
            VaultRequest::new_with_application(
                VaultAction::GetCache {
                    project: "demo".to_owned(),
                    address: project_address("demo"),
                },
                context,
            )
            .unwrap(),
            207,
        );
        assert!(
            result.result.unwrap_err().interaction.is_some(),
            "a grant for one folder must not authorize another folder or missing folder"
        );
    }
    let mismatched = service
        .handle(&provider, get_scoped("demo", "other-project"), 208)
        .result
        .unwrap_err();
    assert_eq!(
        mismatched.code,
        VaultResponseErrorCode::AuthorizationRequired
    );
    assert!(
        mismatched.interaction.is_none(),
        "a mismatched project address must not even create an approvable request"
    );
    let revoked = service.handle(
        &manager,
        VaultRequest::new(VaultAction::RevokePermission {
            id: interaction.id.clone(),
        })
        .unwrap(),
        209,
    );
    assert!(matches!(
        revoked.result,
        Ok(VaultResponseBody::PermissionChanged {
            status: PermissionChange::Revoked
        })
    ));
    let remaining = service.handle(
        &manager,
        VaultRequest::new(VaultAction::ListPermissions).unwrap(),
        210,
    );
    let Ok(VaultResponseBody::Permissions { permissions, .. }) = remaining.result else {
        panic!("expected permission list");
    };
    assert!(
        permissions
            .iter()
            .all(|permission| permission.id != interaction.id)
    );
    let new_interaction = service
        .handle(&provider, get("demo"), 211)
        .result
        .unwrap_err()
        .interaction
        .expect("revocation must remove the underlying entry authority");
    let denied = service.handle(
        &manager,
        VaultRequest::new(VaultAction::DenyPermission {
            id: new_interaction.id.clone(),
        })
        .unwrap(),
        212,
    );
    assert!(matches!(
        denied.result,
        Ok(VaultResponseBody::PermissionChanged {
            status: PermissionChange::Denied
        })
    ));
    let observed = service.handle(
        &provider,
        VaultRequest::new(VaultAction::WaitPermission {
            id: new_interaction.id,
            timeout_ms: 1,
        })
        .unwrap(),
        212,
    );
    assert!(matches!(
        observed.result,
        Ok(VaultResponseBody::PermissionWait {
            status: PermissionWaitStatus::Denied
        })
    ));
}

/// The launch chain is display context read from a spoofable process table
/// (see `VaultApplicationContext::declared_launch_chain`). A grant binds the
/// authenticated caller and the target, so the same provider launched from
/// another program is covered by it, and the chain must not be mistaken for
/// a check that it is not.
#[test]
fn declared_launch_chain_is_shown_but_does_not_scope_the_grant() {
    let (directory, service) = service(100, UnsealLeasePolicy::default());
    let provider = caller();
    let get = |launcher: &str| {
        let application = VaultApplicationContext::new(
            Some("demo".to_owned()),
            Some("production".to_owned()),
            Some(format!(
                "{}/projects/first",
                if cfg!(windows) { "C:" } else { "" }
            )),
            Some("deploy".to_owned()),
        )
        .unwrap()
        .with_declared_launch_chain(vec!["secretspec".to_owned(), launcher.to_owned()])
        .unwrap();
        VaultRequest::new_with_application(
            VaultAction::GetCache {
                project: "demo".to_owned(),
                address: project_address("demo"),
            },
            application,
        )
        .unwrap()
    };

    let denied = service.handle(&provider, get("terminal"), 101);
    assert!(denied.result.unwrap_err().interaction.is_some());
    let manager = CallerIdentity::new(
        CallerPlatform::Linux,
        "uid:1000",
        "dev.factorseal.cli",
        [9; 32],
        None,
    )
    .unwrap();
    service.authorize_permission_manager(&manager, 101).unwrap();
    let listed = service.handle(
        &manager,
        VaultRequest::new(VaultAction::ListPermissions).unwrap(),
        102,
    );
    let Ok(VaultResponseBody::Permissions { permissions, .. }) = listed.result else {
        panic!("expected one pending permission");
    };
    assert_eq!(
        permissions[0].application.declared_launch_chain,
        ["secretspec", "terminal"]
    );
    let PermissionState::Pending { challenge, .. } = &permissions[0].state else {
        panic!("expected pending permission");
    };
    let unsealed = Vault::unseal_for_test(&directory.path().join("factorseal")).unwrap();
    let signature = unsealed
        .sign_permission_challenge(&permissions[0].id, challenge, Some(3_600))
        .unwrap();
    let approved = service.handle(
        &manager,
        VaultRequest::new(VaultAction::ApprovePermission {
            id: permissions[0].id.clone(),
            signature,
            duration_seconds: Some(3_600),
            single_use: false,
        })
        .unwrap(),
        103,
    );
    assert!(matches!(
        approved.result,
        Ok(VaultResponseBody::PermissionChanged {
            status: PermissionChange::Granted
        })
    ));

    let other_launcher = service.handle(&provider, get("another-program"), 104);
    assert!(matches!(
        other_launcher.result,
        Ok(VaultResponseBody::Secret { .. })
    ));
}

/// Seal `service` and open the same vault again, as an unlock after a seal
/// does.
fn reopen_after_seal(
    directory: &tempfile::TempDir,
    service: VaultService,
    now: u64,
) -> VaultService {
    service.seal().unwrap();
    let started = Instant::now();
    while !service.is_seal_complete() {
        assert!(
            started.elapsed() < Duration::from_secs(10),
            "seal did not finish"
        );
        std::thread::sleep(Duration::from_millis(10));
    }
    drop(service);
    let root = directory.path().join("factorseal");
    let store = VaultStore::open(&root, Vault::unseal_for_test(&root).unwrap()).unwrap();
    VaultService::new(store, now, UnsealLeasePolicy::default()).unwrap()
}

/// Real time: a reopened store sweeps expired records by the system clock.
fn wall_clock() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn cache_request(project: &str) -> VaultRequest {
    VaultRequest::new_with_application(
        VaultAction::GetCache {
            project: project.to_owned(),
            address: project_address(project),
        },
        VaultApplicationContext::new(Some(project.to_owned()), None, None, None).unwrap(),
    )
    .unwrap()
}

fn pending_ids(service: &VaultService, manager: &CallerIdentity, now: u64) -> Vec<String> {
    let listed = service.handle(
        manager,
        VaultRequest::new(VaultAction::ListPermissions).unwrap(),
        now,
    );
    let Ok(VaultResponseBody::Permissions { permissions, .. }) = listed.result else {
        panic!("expected permissions");
    };
    permissions
        .into_iter()
        .filter(|permission| matches!(permission.state, PermissionState::Pending { .. }))
        .map(|permission| permission.id)
        .collect()
}

fn permission_manager() -> CallerIdentity {
    CallerIdentity::new(
        CallerPlatform::Linux,
        "uid:1000",
        "dev.factorseal.cli",
        [9; 32],
        None,
    )
    .unwrap()
}

#[test]
fn pending_approval_survives_sealing_and_is_approved_after_unseal() {
    let now = wall_clock();
    let (directory, service) = service(now, UnsealLeasePolicy::default());
    let provider = caller();
    let manager = permission_manager();
    service.authorize_permission_manager(&manager, now).unwrap();
    let interaction = service
        .handle(&provider, cache_request("demo"), now + 1)
        .result
        .unwrap_err()
        .interaction
        .unwrap();

    let service = reopen_after_seal(&directory, service, now + 50);
    assert_eq!(
        pending_ids(&service, &manager, now + 51),
        [interaction.id.as_str()]
    );
    // The caller's retry finds the same request instead of starting over.
    let repeated = service
        .handle(&provider, cache_request("demo"), now + 52)
        .result
        .unwrap_err()
        .interaction
        .unwrap();
    assert_eq!(repeated.id, interaction.id);
    assert_eq!(repeated.expires_at, interaction.expires_at);

    let listed = service.handle(
        &manager,
        VaultRequest::new(VaultAction::ListPermissions).unwrap(),
        now + 53,
    );
    let Ok(VaultResponseBody::Permissions { permissions, .. }) = listed.result else {
        panic!("expected permissions");
    };
    let PermissionState::Pending { challenge, .. } = &permissions[0].state else {
        panic!("expected a pending permission");
    };
    let root = directory.path().join("factorseal");
    let signature = Vault::unseal_for_test(&root)
        .unwrap()
        .sign_permission_challenge(&interaction.id, challenge, Some(60 * 60))
        .unwrap();
    let approved = service.handle(
        &manager,
        VaultRequest::new(VaultAction::ApprovePermission {
            id: interaction.id.clone(),
            signature,
            duration_seconds: Some(60 * 60),
            single_use: false,
        })
        .unwrap(),
        now + 54,
    );
    assert!(matches!(
        approved.result,
        Ok(VaultResponseBody::PermissionChanged {
            status: PermissionChange::Granted
        })
    ));
    assert!(matches!(
        service
            .handle(&provider, cache_request("demo"), now + 55)
            .result,
        Ok(VaultResponseBody::Secret { value: None })
    ));

    // A granted request is no longer pending after the next seal either.
    let service = reopen_after_seal(&directory, service, now + 60);
    assert_eq!(
        pending_ids(&service, &manager, now + 61),
        [] as [std::string::String; 0]
    );
}

fn access_log(service: &VaultService, manager: &CallerIdentity, now: u64) -> Vec<AccessRecord> {
    let listed = service.handle(
        manager,
        VaultRequest::new(VaultAction::ListAccessLog { cursor: None }).unwrap(),
        now,
    );
    let Ok(VaultResponseBody::AccessLog {
        records,
        next_cursor: None,
    }) = listed.result
    else {
        panic!("expected the access log");
    };
    records
}

#[test]
#[allow(clippy::too_many_lines)]
fn reads_by_other_applications_are_logged_and_survive_sealing() {
    let now = wall_clock();
    let (directory, service) = service(now, UnsealLeasePolicy::default());
    let reader = caller();
    let manager = permission_manager();
    service.authorize_permission_manager(&manager, now).unwrap();
    for identity in [&reader, &manager] {
        service
            .authorize_entry(
                identity,
                b"secretspec",
                &address(),
                [GrantPermission::Get, GrantPermission::Put],
                None,
                now,
            )
            .unwrap();
    }
    let get = || {
        VaultRequest::new(VaultAction::Get {
            namespace: b"secretspec".to_vec(),
            address: address(),
        })
        .unwrap()
    };
    assert!(matches!(
        service.handle(&reader, get(), now + 1).result,
        Ok(VaultResponseBody::Secret { value: None })
    ));
    let stored = service.handle(
        &reader,
        VaultRequest::new(VaultAction::Put {
            namespace: b"secretspec".to_vec(),
            address: address(),
            value: WireSecret::new(b"secret".to_vec()).unwrap(),
            evict_at: None,
        })
        .unwrap(),
        now + 2,
    );
    assert!(matches!(stored.result, Ok(VaultResponseBody::Stored)));
    for at in [now + 3, now + 4] {
        assert!(matches!(
            service.handle(&reader, get(), at).result,
            Ok(VaultResponseBody::Secret { value: Some(_) })
        ));
    }
    assert!(matches!(
        service.handle(&manager, get(), now + 5).result,
        Ok(VaultResponseBody::Secret { value: Some(_) })
    ));
    let denied = service
        .handle(&reader, cache_request("demo"), now + 6)
        .result
        .unwrap_err()
        .interaction
        .unwrap();
    service
        .handle(
            &manager,
            VaultRequest::new(VaultAction::DenyPermission { id: denied.id }).unwrap(),
            now + 7,
        )
        .result
        .unwrap();
    assert_eq!(
        service
            .handle(
                &reader,
                VaultRequest::new(VaultAction::ListAccessLog { cursor: None }).unwrap(),
                now + 8,
            )
            .result
            .unwrap_err()
            .code,
        VaultResponseErrorCode::AuthorizationRequired
    );

    let records = access_log(&service, &manager, now + 8);
    let principal = PermissionPrincipal::from(&reader);
    assert_eq!(
        records,
        [
            AccessRecord {
                id: 1,
                at: now + 7,
                count: 1,
                outcome: AccessOutcome::Denied,
                requester: AccessRequester::Program {
                    principal: principal.clone(),
                    application: Some(crate::vault::DeclaredApplication {
                        project: Some("demo".into()),
                        ..Default::default()
                    }),
                },
                scope: DocumentKind::SecretSpecProviderCache,
                namespace: b"demo".to_vec(),
                address: Some(SecretAddress::secret_spec(project_address("demo")).unwrap()),
            },
            AccessRecord {
                id: 0,
                at: now + 4,
                count: 2,
                outcome: AccessOutcome::Allowed,
                requester: AccessRequester::Program {
                    principal,
                    application: None,
                },
                scope: DocumentKind::LocalKeyring,
                namespace: b"secretspec".to_vec(),
                address: Some(address().resolve().unwrap()),
            },
        ]
    );

    let service = reopen_after_seal(&directory, service, now + 20);
    assert_eq!(access_log(&service, &manager, now + 21), records);
    let inventory = service.handle(
        &manager,
        VaultRequest::new(VaultAction::ListVaultEntries {
            cursor: None,
            limit: MAX_LIST_PAGE_SIZE,
        })
        .unwrap(),
        now + 22,
    );
    let Ok(VaultResponseBody::VaultEntries { entries, .. }) = inventory.result else {
        panic!("expected inventory");
    };
    assert!(
        entries
            .iter()
            .all(|entry| entry.document_kind != DocumentKind::Authorization)
    );
}

#[test]
fn reads_are_written_to_the_log_after_half_a_minute() {
    let now = wall_clock();
    let (_directory, service) = service(now, UnsealLeasePolicy::default());
    let reader = caller();
    service
        .authorize_entry(
            &reader,
            b"secretspec",
            &address(),
            [GrantPermission::Get, GrantPermission::Put],
            None,
            now,
        )
        .unwrap();
    let stored = service.handle(
        &reader,
        VaultRequest::new(VaultAction::Put {
            namespace: b"secretspec".to_vec(),
            address: address(),
            value: WireSecret::new(b"secret".to_vec()).unwrap(),
            evict_at: None,
        })
        .unwrap(),
        now + 1,
    );
    assert!(matches!(stored.result, Ok(VaultResponseBody::Stored)));
    let revision = || {
        service
            .state
            .lock_live(Instant::now())
            .unwrap()
            .store()
            .export_revision()
            .unwrap()
    };
    let before = revision();
    let read = service.handle(
        &reader,
        VaultRequest::new(VaultAction::Get {
            namespace: b"secretspec".to_vec(),
            address: address(),
        })
        .unwrap(),
        now + 2,
    );
    assert!(matches!(
        read.result,
        Ok(VaultResponseBody::Secret { value: Some(_) })
    ));
    assert!(
        !service
            .expire_if_needed_at(now + 3, Instant::now())
            .unwrap()
    );
    assert_eq!(revision(), before);
    assert!(
        !service
            .expire_if_needed_at(now + 30, Instant::now())
            .unwrap()
    );
    assert_ne!(revision(), before);
}

#[test]
fn in_process_managers_record_reads_they_make_for_other_apps() {
    let now = wall_clock();
    let (_directory, service) = service(now, UnsealLeasePolicy::default());
    let manager = permission_manager();
    let app = AccessRequester::App {
        package: "com.example.bank".into(),
    };
    assert!(
        service
            .record_personal_access(&manager, app.clone(), "item", AccessOutcome::Allowed, now)
            .is_err()
    );
    service.authorize_permission_manager(&manager, now).unwrap();
    service
        .record_personal_access(
            &manager,
            app.clone(),
            "item",
            AccessOutcome::Allowed,
            now + 1,
        )
        .unwrap();
    let records = access_log(&service, &manager, now + 2);
    assert_eq!(records.len(), 1);
    assert_eq!(records[0].requester, app);
    assert_eq!(
        records[0].namespace,
        crate::personal::PERSONAL_SECRET_NAMESPACE
    );
}

#[test]
fn denied_and_expired_approvals_do_not_return_after_unseal() {
    let now = wall_clock();
    let (directory, service) = service(now, UnsealLeasePolicy::default());
    let provider = caller();
    let manager = permission_manager();
    service.authorize_permission_manager(&manager, now).unwrap();
    let denied = service
        .handle(&provider, cache_request("denied"), now + 1)
        .result
        .unwrap_err()
        .interaction
        .unwrap();
    let kept = service
        .handle(&provider, cache_request("kept"), now + 2)
        .result
        .unwrap_err()
        .interaction
        .unwrap();
    assert!(matches!(
        service
            .handle(
                &manager,
                VaultRequest::new(VaultAction::DenyPermission {
                    id: denied.id.clone()
                })
                .unwrap(),
                now + 3,
            )
            .result,
        Ok(VaultResponseBody::PermissionChanged {
            status: PermissionChange::Denied
        })
    ));

    let service = reopen_after_seal(&directory, service, now + 10);
    assert_eq!(
        pending_ids(&service, &manager, now + 11),
        [kept.id.as_str()]
    );

    // Unsealed again after the request's seven-day lifetime.
    let service = reopen_after_seal(&directory, service, kept.expires_at + 1);
    assert_eq!(
        pending_ids(&service, &manager, kept.expires_at + 2),
        [] as [std::string::String; 0]
    );
}

#[test]
fn approval_overload_returns_no_interaction_and_preserves_existing_requests() {
    let (_directory, service) = service(100, UnsealLeasePolicy::default());
    let provider = caller();
    let request = |index| {
        let project = format!("project-{index}");
        VaultRequest::new_with_application(
            VaultAction::GetCache {
                address: project_address(&project),
                project: project.clone(),
            },
            VaultApplicationContext::new(Some(project), None, None, None).unwrap(),
        )
        .unwrap()
    };
    let original = service
        .handle(&provider, request(0), 100)
        .result
        .unwrap_err()
        .interaction
        .unwrap();
    for index in 1..8 {
        assert!(
            service
                .handle(&provider, request(index), 100)
                .result
                .unwrap_err()
                .interaction
                .is_some()
        );
    }
    let error = service
        .handle(&provider, request(8), 100)
        .result
        .unwrap_err();
    assert_eq!(error.code, VaultResponseErrorCode::AuthorizationRequired);
    assert_eq!(error.message, "approval request limit reached; retry later");
    assert!(error.interaction.is_none());
    let repeated = service
        .handle(&provider, request(0), 100)
        .result
        .unwrap_err()
        .interaction
        .unwrap();
    assert_eq!(original.id, repeated.id);
    assert_eq!(original.expires_at, repeated.expires_at);
}

#[test]
fn approval_wait_wakes_on_revision_change_and_times_out_unchanged() {
    for timeout_ms in [0, super::super::MAX_PERMISSION_WAIT_MS + 1] {
        assert!(
            VaultRequest::new(VaultAction::WaitPermissions {
                after_revision: 0,
                timeout_ms,
            })
            .unwrap()
            .validate()
            .is_err()
        );
    }
    let (_directory, service) = service(100, UnsealLeasePolicy::default());
    let service = std::sync::Arc::new(service);
    let manager = CallerIdentity::new(
        CallerPlatform::Linux,
        "uid:1000",
        "dev.factorseal.cli",
        [9; 32],
        None,
    )
    .unwrap();
    service.authorize_permission_manager(&manager, 100).unwrap();

    let timed_out = service.handle(
        &manager,
        VaultRequest::new(VaultAction::WaitPermissions {
            after_revision: 0,
            timeout_ms: 10,
        })
        .unwrap(),
        101,
    );
    assert!(matches!(
        timed_out.result,
        Ok(VaultResponseBody::Permissions {
            revision: 0,
            permissions, ..
        }) if permissions.is_empty()
    ));

    let barrier = std::sync::Arc::new(std::sync::Barrier::new(2));
    let waiter_service = std::sync::Arc::clone(&service);
    let waiter_manager = manager.clone();
    let waiter_barrier = std::sync::Arc::clone(&barrier);
    let waiter = std::thread::spawn(move || {
        waiter_barrier.wait();
        waiter_service.handle(
            &waiter_manager,
            VaultRequest::new(VaultAction::WaitPermissions {
                after_revision: 0,
                timeout_ms: 1_000,
            })
            .unwrap(),
            102,
        )
    });
    barrier.wait();

    let provider = caller();
    let request = VaultRequest::new_with_application(
        VaultAction::GetCache {
            project: "demo".to_owned(),
            address: project_address("demo"),
        },
        VaultApplicationContext::new(
            Some("demo".to_owned()),
            Some("default".to_owned()),
            None,
            Some("test notification".to_owned()),
        )
        .unwrap(),
    )
    .unwrap();
    assert!(service.handle(&provider, request, 103).result.is_err());

    let changed = waiter.join().unwrap();
    assert!(matches!(
        changed.result,
        Ok(VaultResponseBody::Permissions {
            revision,
            permissions, ..
        }) if revision > 0 && permissions.len() == 1
    ));
}

#[test]
fn approval_wait_wakes_when_a_grant_expires_without_another_request() {
    let (directory, service) = service(100, UnsealLeasePolicy::default());
    let manager = permission_manager();
    service.authorize_permission_manager(&manager, 100).unwrap();
    let interaction = service
        .handle(&caller(), cache_request("demo"), 100)
        .result
        .unwrap_err()
        .interaction
        .unwrap();
    let VaultResponseBody::Permissions { permissions, .. } = service
        .handle(
            &manager,
            VaultRequest::new(VaultAction::ListPermissions).unwrap(),
            100,
        )
        .result
        .unwrap()
    else {
        panic!("expected pending permission")
    };
    let PermissionState::Pending { challenge, .. } = permissions[0].state else {
        panic!("expected pending permission")
    };
    let signature = Vault::unseal_for_test(&directory.path().join("factorseal"))
        .unwrap()
        .sign_permission_challenge(&interaction.id, &challenge, Some(60))
        .unwrap();
    service
        .handle(
            &manager,
            VaultRequest::new(VaultAction::ApprovePermission {
                id: interaction.id.clone(),
                signature,
                duration_seconds: Some(60),
                single_use: false,
            })
            .unwrap(),
            100,
        )
        .result
        .unwrap();
    let (before, permissions) = crate::read_permission_pages(
        |action| {
            service
                .handle(&manager, VaultRequest::new(action)?, 100)
                .result
                .map_err(|error| VaultError::Protocol(error.message))
        },
        None,
    )
    .unwrap();
    let PermissionState::Granted {
        expires_at: Some(expiry),
        ..
    } = permissions[0].state
    else {
        panic!("expected expiring grant")
    };
    let started = Instant::now();
    let response = service.handle(
        &manager,
        VaultRequest::new(VaultAction::WaitPermissions {
            after_revision: before,
            timeout_ms: super::super::MAX_PERMISSION_WAIT_MS,
        })
        .unwrap(),
        expiry - 1,
    );
    let VaultResponseBody::Permissions {
        revision,
        permissions,
        ..
    } = response.result.unwrap()
    else {
        panic!("unexpected permission response")
    };
    assert_ne!(revision, before);
    assert!(
        permissions
            .iter()
            .all(|permission| permission.id != interaction.id)
    );
    assert!(started.elapsed() < Duration::from_secs(3));
}

#[test]
fn approval_wait_wakes_on_seal_without_waiting_for_its_timeout() {
    let (_directory, service) = service(100, UnsealLeasePolicy::default());
    let service = std::sync::Arc::new(service);
    let manager = caller();
    service.authorize_permission_manager(&manager, 100).unwrap();
    let (revision, _) = crate::read_permission_pages(
        |action| {
            service
                .handle(&manager, VaultRequest::new(action)?, 100)
                .result
                .map_err(|error| VaultError::Protocol(error.message))
        },
        None,
    )
    .unwrap();
    let started = Instant::now();
    let waiter_service = std::sync::Arc::clone(&service);
    let waiter = std::thread::spawn(move || {
        waiter_service.handle(
            &manager,
            VaultRequest::new(VaultAction::WaitPermissions {
                after_revision: revision,
                timeout_ms: super::super::MAX_PERMISSION_WAIT_MS,
            })
            .unwrap(),
            100,
        )
    });
    service.seal().unwrap();
    assert_eq!(
        waiter.join().unwrap().result.unwrap_err().code,
        VaultResponseErrorCode::Sealed
    );
    assert!(started.elapsed() < Duration::from_secs(3));
}

#[test]
fn direct_service_requests_obey_the_wire_size_bound() {
    let (_directory, service) = service(100, UnsealLeasePolicy::default());
    let request = VaultRequest::new(VaultAction::Put {
        namespace: b"secretspec".to_vec(),
        address: address(),
        // JSON represents bytes as decimal array elements, so this is
        // unambiguously larger than the one-MiB protocol message limit.
        value: WireSecret::new(vec![0; MAX_MESSAGE_BYTES]).unwrap(),
        evict_at: None,
    })
    .unwrap();

    let response = service.handle(&caller(), request, 100);

    assert_eq!(
        response.result.unwrap_err().code,
        VaultResponseErrorCode::InvalidRequest
    );
}

#[test]
fn wire_errors_never_echo_internal_or_secret_details() {
    let marker = "visible-project/API_TOKEN=needle-secret-value";
    for error in [
        VaultError::InvalidData(marker.to_owned()),
        VaultError::Protocol(marker.to_owned()),
        VaultError::Database(marker.to_owned()),
        VaultError::Protection(marker.to_owned()),
    ] {
        let response = response_error(&error);
        assert!(!response.message.contains(marker));
        assert!(!response.message.contains("API_TOKEN"));
    }
}

#[test]
fn exact_grant_is_required_and_replay_is_rejected() {
    let (_directory, service) = service(100, UnsealLeasePolicy::default());
    let caller = caller();
    let put_id = RequestId::from_bytes([1; REQUEST_ID_BYTES]);
    let put = || {
        VaultRequest::with_id(
            put_id,
            VaultAction::Put {
                namespace: b"secretspec".to_vec(),
                address: address(),
                value: WireSecret::new(b"secret".to_vec()).unwrap(),
                evict_at: None,
            },
        )
    };
    let denied = service.handle(&caller, put(), 101);
    assert_eq!(
        denied.result.unwrap_err().code,
        VaultResponseErrorCode::AuthorizationRequired
    );

    service
        .authorize_entry(
            &caller,
            b"secretspec",
            &address(),
            [GrantPermission::Put],
            None,
            101,
        )
        .unwrap();
    let replayed = service.handle(&caller, put(), 102);
    assert_eq!(
        replayed.result.unwrap_err().code,
        VaultResponseErrorCode::Replay
    );

    let accepted = service.handle(
        &caller,
        VaultRequest::new(VaultAction::Put {
            namespace: b"secretspec".to_vec(),
            address: address(),
            value: WireSecret::new(b"secret".to_vec()).unwrap(),
            evict_at: None,
        })
        .unwrap(),
        102,
    );
    assert!(matches!(accepted.result, Ok(VaultResponseBody::Stored)));
}

#[test]
fn caller_identity_is_part_of_grant_authority() {
    let (_directory, service) = service(100, UnsealLeasePolicy::default());
    let caller = caller();
    service
        .authorize_entry(
            &caller,
            b"secretspec",
            &address(),
            [GrantPermission::Get],
            None,
            100,
        )
        .unwrap();
    let other = CallerIdentity::new(
        CallerPlatform::Linux,
        "uid:1000",
        "dev.secretspec.cli",
        [8; 32],
        None,
    )
    .unwrap();
    let response = service.handle(
        &other,
        VaultRequest::new_with_application(
            VaultAction::Get {
                namespace: b"secretspec".to_vec(),
                address: address(),
            },
            VaultApplicationContext::new(
                Some("authorized-project".to_owned()),
                Some("default".to_owned()),
                None,
                Some("declared reason".to_owned()),
            )
            .unwrap(),
        )
        .unwrap(),
        101,
    );
    assert_eq!(
        response.result.unwrap_err().code,
        VaultResponseErrorCode::AuthorizationRequired
    );
}

#[test]
fn local_keyring_operations_are_separate_from_disposable_cache_entries() {
    let (_directory, service) = service(100, UnsealLeasePolicy::default());
    let caller = caller();
    service
        .authorize_namespace(
            &caller,
            b"factorseal/keyring/v1",
            [GrantPermission::Get, GrantPermission::Put],
            None,
            100,
        )
        .unwrap();

    let stored = service.handle(
        &caller,
        VaultRequest::new(VaultAction::Put {
            namespace: b"factorseal/keyring/v1".to_vec(),
            address: address(),
            value: WireSecret::new(b"durable secret".to_vec()).unwrap(),
            evict_at: None,
        })
        .unwrap(),
        101,
    );
    assert!(matches!(stored.result, Ok(VaultResponseBody::Stored)));

    service
        .authorize_cache_namespace(
            &caller,
            b"factorseal-keyring",
            [GrantPermission::Get],
            None,
            101,
        )
        .unwrap();
    let cache_read = service.handle(
        &caller,
        VaultRequest::new(VaultAction::GetCache {
            project: "factorseal-keyring".to_owned(),
            address: project_address("factorseal-keyring"),
        })
        .unwrap(),
        102,
    );
    assert!(matches!(
        cache_read.result,
        Ok(VaultResponseBody::Secret { value: None })
    ));

    let local_read = service.handle(
        &caller,
        VaultRequest::new(VaultAction::Get {
            namespace: b"factorseal/keyring/v1".to_vec(),
            address: address(),
        })
        .unwrap(),
        103,
    );
    let Ok(VaultResponseBody::Secret { value: Some(value) }) = local_read.result else {
        panic!("expected durable keyring secret");
    };
    assert_eq!(value.expose(), b"durable secret");
}

#[test]
fn cache_grants_cannot_authorize_durable_keyring_operations() {
    let (_directory, service) = service(100, UnsealLeasePolicy::default());
    let caller = caller();
    service
        .authorize_cache_namespace(&caller, b"shared-name", [GrantPermission::Put], None, 100)
        .unwrap();

    let response = service.handle(
        &caller,
        VaultRequest::new(VaultAction::Put {
            namespace: b"shared-name".to_vec(),
            address: address(),
            value: WireSecret::new(b"must not persist".to_vec()).unwrap(),
            evict_at: None,
        })
        .unwrap(),
        101,
    );
    assert_eq!(
        response.result.unwrap_err().code,
        VaultResponseErrorCode::AuthorizationRequired
    );
}

#[test]
fn batch_mutations_are_pre_authorized_and_commit_together() {
    let (_directory, service) = service(100, UnsealLeasePolicy::default());
    let caller = caller();
    let first = WireSecretAddress::new("secretspec/demo/first", None);
    let second = WireSecretAddress::new("secretspec/demo/second", None);
    service
        .authorize_entry(
            &caller,
            b"secretspec",
            &first,
            [GrantPermission::Get, GrantPermission::Put],
            None,
            100,
        )
        .unwrap();

    let denied = service.handle(
        &caller,
        VaultRequest::new(VaultAction::Mutate {
            namespace: b"secretspec".to_vec(),
            mutations: vec![
                VaultMutation::Put {
                    address: first.clone(),
                    value: WireSecret::new(b"first".to_vec()).unwrap(),
                    evict_at: None,
                },
                VaultMutation::Put {
                    address: second.clone(),
                    value: WireSecret::new(b"second".to_vec()).unwrap(),
                    evict_at: None,
                },
            ],
        })
        .unwrap(),
        101,
    );
    assert_eq!(
        denied.result.unwrap_err().code,
        VaultResponseErrorCode::AuthorizationRequired
    );

    let absent = service.handle(
        &caller,
        VaultRequest::new(VaultAction::Get {
            namespace: b"secretspec".to_vec(),
            address: first.clone(),
        })
        .unwrap(),
        102,
    );
    assert!(matches!(
        absent.result,
        Ok(VaultResponseBody::Secret { value: None })
    ));

    service
        .authorize_entry(
            &caller,
            b"secretspec",
            &second,
            [GrantPermission::Get, GrantPermission::Put],
            None,
            102,
        )
        .unwrap();
    let stored = service.handle(
        &caller,
        VaultRequest::new(VaultAction::Mutate {
            namespace: b"secretspec".to_vec(),
            mutations: vec![
                VaultMutation::Put {
                    address: first.clone(),
                    value: WireSecret::new(b"first".to_vec()).unwrap(),
                    evict_at: None,
                },
                VaultMutation::Put {
                    address: second.clone(),
                    value: WireSecret::new(b"second".to_vec()).unwrap(),
                    evict_at: None,
                },
            ],
        })
        .unwrap(),
        103,
    );
    assert!(matches!(stored.result, Ok(VaultResponseBody::Mutated)));

    for (address, expected) in [(first, b"first".as_slice()), (second, b"second")] {
        let response = service.handle(
            &caller,
            VaultRequest::new(VaultAction::Get {
                namespace: b"secretspec".to_vec(),
                address,
            })
            .unwrap(),
            104,
        );
        let Ok(VaultResponseBody::Secret { value: Some(value) }) = response.result else {
            panic!("expected a stored batch secret");
        };
        assert_eq!(value.expose(), expected);
    }
}

#[test]
fn idle_deadline_seals_without_a_request() {
    let policy = UnsealLeasePolicy {
        idle_timeout: Duration::from_secs(5),
        maximum_lifetime: Duration::from_secs(10),
    };
    let (_directory, service) = service(100, policy);
    let idle_expires_at = service.state.idle_expires_at();
    assert!(
        !service
            .expire_if_needed_at(
                104,
                idle_expires_at.checked_sub(Duration::from_secs(1)).unwrap(),
            )
            .unwrap()
    );
    assert!(service.expire_if_needed_at(105, idle_expires_at).unwrap());

    let response = service.handle(
        &caller(),
        VaultRequest::new(VaultAction::Status).unwrap(),
        105,
    );
    assert_eq!(
        response.result.unwrap_err().code,
        VaultResponseErrorCode::Sealed
    );
}

#[test]
fn status_requests_do_not_refresh_the_idle_deadline() {
    let policy = UnsealLeasePolicy {
        idle_timeout: Duration::from_secs(5),
        maximum_lifetime: Duration::from_secs(10),
    };
    let (_directory, service) = service(100, policy);
    let idle_expires_at = service.state.idle_expires_at();

    let response = service.handle_at(
        &caller(),
        VaultRequest::new(VaultAction::Status).unwrap(),
        104,
        idle_expires_at.checked_sub(Duration::from_secs(1)).unwrap(),
    );
    let VaultResponseBody::Status { idle_deadline, .. } = response.result.unwrap() else {
        panic!("expected status response");
    };
    assert_eq!(idle_deadline, 105);
    assert!(service.expire_if_needed_at(105, idle_expires_at).unwrap());
}

#[test]
fn wall_clock_rollback_does_not_extend_the_unseal_lease() {
    let policy = UnsealLeasePolicy {
        idle_timeout: Duration::from_secs(5),
        maximum_lifetime: Duration::from_secs(10),
    };
    let (_directory, service) = service(100, policy);
    let idle_expires_at = service.state.idle_expires_at();

    assert!(
        service.expire_if_needed_at(50, idle_expires_at).unwrap(),
        "the monotonic deadline must win even if Unix time moves backward"
    );
}

#[test]
fn storage_eviction_sweeps_at_most_once_a_second() {
    let (_directory, service) = service(100, UnsealLeasePolicy::default());
    for _ in 0..5 {
        assert!(!service.expire_if_needed(100).unwrap());
    }
    assert_eq!(
        service.purge_count(),
        0,
        "opening the store already swept this second"
    );

    for _ in 0..5 {
        assert!(!service.expire_if_needed(101).unwrap());
    }
    assert_eq!(service.purge_count(), 1);

    assert!(!service.expire_if_needed(102).unwrap());
    assert_eq!(service.purge_count(), 2);
}

#[test]
fn explicit_seal_invalidates_the_service() {
    let (_directory, service) = service(100, UnsealLeasePolicy::default());
    let caller = caller();
    service
        .authorize_namespace(&caller, b"secretspec", [GrantPermission::Seal], None, 100)
        .unwrap();
    let response = service.handle(
        &caller,
        VaultRequest::new(VaultAction::Seal {
            namespace: b"secretspec".to_vec(),
        })
        .unwrap(),
        101,
    );
    assert!(matches!(response.result, Ok(VaultResponseBody::Sealed)));
    assert!(service.expire_if_needed(101).unwrap());
}

#[test]
fn lifecycle_seal_survives_a_poisoned_request_mutex() {
    let (_directory, service) = service(100, UnsealLeasePolicy::default());
    let poisoned = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        service.poison_state_for_test();
    }));
    assert!(poisoned.is_err());

    service.seal().unwrap();
    assert!(service.state.is_sealed());
}

#[test]
fn export_obeys_record_delivery_expiry() {
    let (_directory, service) = service(100, UnsealLeasePolicy::default());
    let manager = caller();
    service.authorize_permission_manager(&manager, 100).unwrap();
    let revision = || {
        let response = service.handle(
            &manager,
            VaultRequest::new(VaultAction::ExportRevision).unwrap(),
            100,
        );
        let VaultResponseBody::ExportRevision { revision } = response.result.unwrap() else {
            panic!("unexpected revision response")
        };
        revision
    };
    let before = revision();
    let entry = VaultEntryMetadata {
        access_project: None,
        display_name: None,
        display_type: None,
        display_username: None,
        display_website: None,
        updated_at: None,
        favorite: false,
        document_kind: DocumentKind::LocalKeyring,
        partition: b"audit".to_vec(),
        address: SecretAddress::new("token", None).unwrap(),
    };
    let imported = service.handle(
        &manager,
        VaultRequest::new(VaultAction::ImportVaultEntry {
            entry: entry.clone(),
            value: WireSecret::new(b"secret".to_vec()).unwrap(),
            evict_at: Some(150),
            replace_existing: false,
            expected_version: None,
        })
        .unwrap(),
        100,
    );
    assert!(imported.result.is_ok());
    let after = revision();
    assert_ne!(before, after);
    assert_eq!(revision(), after);
    let started = Instant::now();
    let response = service.handle(
        &manager,
        VaultRequest::new(VaultAction::ExportVaultEntry { entry }).unwrap(),
        100,
    );
    assert!(response.result.is_ok());
    assert!(
        response.delivery_deadline.unwrap() <= started + Duration::from_secs(50),
        "export delivery deadline exceeds the record expiry"
    );
}

#[test]
fn pending_permissions_fit_transport() {
    let (_directory, service) = service(100, UnsealLeasePolicy::default());
    let manager = caller();
    service.authorize_permission_manager(&manager, 100).unwrap();
    let prefix = if cfg!(windows) { "C:/" } else { "/" };
    for i in 0..33 {
        let project = format!("audit-{i}");
        let context = VaultApplicationContext::new(
            Some(project.clone()),
            None,
            Some(format!("{}{}", prefix, "\t".repeat(32768 - prefix.len()))),
            None,
        )
        .unwrap();
        let request = VaultRequest::new_with_application(
            VaultAction::GetCache {
                project: project.clone(),
                address: SecretSpecAddress::convention(&project, "default", "TOKEN").unwrap(),
            },
            context,
        )
        .unwrap();
        // Distinct callers keep the pagination stress test within per-caller limits.
        let requester = CallerIdentity::new(
            CallerPlatform::Linux,
            "uid:1000",
            format!("audit-{i}"),
            [7; 32],
            None,
        )
        .unwrap();
        let response = service.handle(&requester, request, 100);
        assert_eq!(
            response.result.unwrap_err().code,
            VaultResponseErrorCode::AuthorizationRequired
        );
    }
    let response = service.handle(
        &manager,
        VaultRequest::new(VaultAction::ListPermissions).unwrap(),
        100,
    );
    assert!(response.result.is_ok());
    assert!(
        response.encode().is_ok(),
        "valid pending approvals made the permission list undeliverable"
    );
    let (revision, all) = crate::read_permission_pages(
        |action| {
            let response = service.handle(&manager, VaultRequest::new(action)?, 100);
            // Exercise the wire bound on every page, not just the first one.
            VaultResponse::decode(&response.encode()?)?
                .result
                .map_err(|_| VaultError::Conflict)
        },
        None,
    )
    .unwrap();
    assert_eq!(all.len(), 33);
    let page = service.handle(
        &manager,
        VaultRequest::new(VaultAction::WaitPermissions {
            after_revision: 0,
            timeout_ms: 1,
        })
        .unwrap(),
        100,
    );
    assert!(page.encode().is_ok());
    let id = all[0].id.clone();
    service
        .handle(
            &manager,
            VaultRequest::new(VaultAction::DenyPermission { id: id.clone() }).unwrap(),
            100,
        )
        .result
        .unwrap();
    let stale = service.handle(
        &manager,
        VaultRequest::new(VaultAction::ListPermissionsPage {
            revision,
            cursor: id,
        })
        .unwrap(),
        100,
    );
    assert_eq!(
        stale.result.unwrap_err().code,
        VaultResponseErrorCode::Conflict
    );
}

#[test]
fn checked_mutations_reject_stale_state_without_partial_writes() {
    use sha2::{Digest as _, Sha256};
    let (_directory, service) = service(100, UnsealLeasePolicy::default());
    let caller = caller();
    let address = address();
    service
        .authorize_entry(
            &caller,
            b"secretspec",
            &address,
            [GrantPermission::Get, GrantPermission::Put],
            None,
            100,
        )
        .unwrap();
    let mutate = |expected_sha256, value: &[u8]| {
        // Put intentionally precedes Check: all checks must pass before any write.
        let request = VaultRequest::new(VaultAction::Mutate {
            namespace: b"secretspec".to_vec(),
            mutations: vec![
                VaultMutation::Put {
                    address: address.clone(),
                    value: WireSecret::new(value.to_vec()).unwrap(),
                    evict_at: None,
                },
                VaultMutation::Check {
                    address: address.clone(),
                    expected_sha256,
                },
            ],
        })
        .unwrap();
        let request = VaultRequest::decode(&request.encode().unwrap()).unwrap();
        service.handle(&caller, request, 101).result
    };
    assert!(mutate(None, b"initial").is_ok());
    assert_eq!(
        mutate(None, b"lost update").unwrap_err().code,
        VaultResponseErrorCode::Conflict
    );
    assert_eq!(
        mutate(Some(Sha256::digest(b"stale").into()), b"lost update")
            .unwrap_err()
            .code,
        VaultResponseErrorCode::Conflict
    );
    assert!(mutate(Some(Sha256::digest(b"initial").into()), b"updated").is_ok());
    let result = service
        .handle(
            &caller,
            VaultRequest::new(VaultAction::Get {
                namespace: b"secretspec".to_vec(),
                address,
            })
            .unwrap(),
            102,
        )
        .result
        .unwrap();
    let VaultResponseBody::Secret { value: Some(value) } = result else {
        panic!("missing value")
    };
    assert_eq!(value.expose(), b"updated");
}

#[test]
fn dialog_cache_write_is_manager_only_and_does_not_grant_future_writes() {
    let (_directory, service) = service(100, UnsealLeasePolicy::default());
    let manager = caller();
    let write = || {
        VaultRequest::new(VaultAction::WriteCacheFromDialog {
            project: "demo".to_owned(),
            address: project_address("demo"),
            value: WireSecret::new(b"entered-in-dialog".to_vec()).unwrap(),
            evict_at: Some(300),
        })
        .unwrap()
    };
    assert!(service.handle(&manager, write(), 101).result.is_err());
    service.authorize_permission_manager(&manager, 101).unwrap();
    assert!(matches!(
        service.handle(&manager, write(), 102).result,
        Ok(VaultResponseBody::Stored)
    ));
    let permissions = service
        .handle(
            &manager,
            VaultRequest::new(VaultAction::ListPermissions).unwrap(),
            103,
        )
        .result
        .unwrap();
    assert!(
        matches!(permissions, VaultResponseBody::Permissions { permissions, .. } if permissions.is_empty())
    );
    let ordinary = VaultRequest::new(VaultAction::PutCache {
        project: "demo".to_owned(),
        address: project_address("demo"),
        value: WireSecret::new(b"unapproved-replacement".to_vec()).unwrap(),
        evict_at: None,
    })
    .unwrap();
    assert!(service.handle(&manager, ordinary, 104).result.is_err());
    service
        .authorize_document_kind(
            &manager,
            DocumentKind::SecretSpecProviderCache,
            [GrantPermission::Get],
            None,
            104,
        )
        .unwrap();
    let read = VaultRequest::new(VaultAction::GetCache {
        project: "demo".to_owned(),
        address: project_address("demo"),
    })
    .unwrap();
    let VaultResponseBody::Secret { value: Some(value) } =
        service.handle(&manager, read, 105).result.unwrap()
    else {
        panic!("stored value")
    };
    assert_eq!(value.expose(), b"entered-in-dialog");
}

#[cfg(feature = "browser")]
mod browser_integration {
    use super::*;
    use crate::browser::{Action, Command, OneTimePassword, Signed, WorkerAction, WorkerReply};
    use ed25519_dalek::{Signer, SigningKey};

    fn scoped(sequence: u32, fields: &[crate::personal::fill::Field]) -> Signed {
        signed(
            sequence,
            Action::Fields {
                origin: "https://example.com".into(),
                document: "doc".into(),
                fields: fields.to_vec(),
                registration: None,
                limits: None,
            },
        )
    }

    #[test]
    fn split_steps_issue_single_use_field_specific_tickets() {
        use crate::personal::fill::Field::*;
        let (_dir, service, manager) = paired_for_one_time();
        for (index, field, expected) in [
            (10, Username, "alice"),
            (20, CurrentPassword, "correct horse"),
        ] {
            let (ticket, mut candidates) = review(&service, &manager, &scoped(index, &[field]));
            let action = WorkerAction::Release {
                ticket: ticket.clone(),
                candidate: candidates.remove(0),
                confirmation: signed(index + 1, Action::Confirm { nonce: ticket }),
            };
            let WorkerReply::Fields { values } =
                request(&service, &manager, action.clone()).unwrap()
            else {
                panic!("expected a scoped fill")
            };
            assert_eq!(values.len(), 1);
            assert_eq!(values[0].0, field);
            assert_eq!(values[0].1.expose(), expected.as_bytes());
            assert!(request(&service, &manager, action).is_err());
        }
        assert_eq!(
            review(&service, &manager, &scoped(30, &[OneTimeCode])).1,
            []
        );
        for fields in [
            vec![Username, CurrentPassword],
            vec![Username, Username],
            vec![Email, CcNumber],
            vec![],
        ] {
            assert!(scoped(50, &fields).verify().is_err());
        }
    }

    #[test]
    fn a_generation_ticket_cannot_release_an_existing_secret() {
        use crate::personal::fill::Field::*;
        let (_dir, service, manager) = paired_for_one_time();
        let (ticket, mut candidates) = review(&service, &manager, &scoped(10, &[Username]));
        let wrong = WorkerAction::ConfirmGeneration {
            save: None,
            ticket: ticket.clone(),
            confirmation: signed(11, Action::Confirm { nonce: ticket }),
        };
        assert!(request(&service, &manager, wrong).is_err());
        let (ticket, items) = review(&service, &manager, &scoped(12, &[NewPassword]));
        assert_eq!(items, []);
        let action = WorkerAction::Release {
            ticket: ticket.clone(),
            candidate: candidates.remove(0),
            confirmation: signed(13, Action::Confirm { nonce: ticket }),
        };
        assert!(request(&service, &manager, action).is_err());
        let (ticket, _) = review(&service, &manager, &scoped(14, &[NewPassword]));
        let confirm = WorkerAction::ConfirmGeneration {
            save: None,
            ticket: ticket.clone(),
            confirmation: signed(15, Action::Confirm { nonce: ticket }),
        };
        assert!(matches!(
            request(&service, &manager, confirm.clone()),
            Ok(WorkerReply::Done)
        ));
        assert!(request(&service, &manager, confirm).is_err());
    }

    fn registration(sequence: u32, username: &str, field: crate::personal::fill::Field) -> Signed {
        signed(
            sequence,
            Action::Fields {
                origin: "https://example.com".into(),
                document: "doc".into(),
                fields: vec![field],
                registration: Some(username.into()),
                limits: None,
            },
        )
    }

    #[test]
    fn generation_can_only_create_the_reviewed_account_once() {
        use crate::personal::fill::Field::{NewPassword, Username};
        for bad in ["", "  ", "a\nb", &"a".repeat(513)] {
            assert!(registration(1, bad, NewPassword).verify().is_err());
        }
        assert!(registration(1, "alice", Username).verify().is_err());
        let (_dir, service, manager) = paired_for_one_time();
        let lookup = |request| review(&service, &manager, &request);
        let commit = |seq, ticket: String, save: bool| {
            request(
                &service,
                &manager,
                WorkerAction::ConfirmGeneration {
                    ticket: ticket.clone(),
                    confirmation: signed(seq, Action::Confirm { nonce: ticket }),
                    save: save
                        .then(|| std::sync::Arc::new(WireSecret::new(b"demo".to_vec()).unwrap())),
                },
            )
        };
        let (unnamed, _) = lookup(scoped(10, &[NewPassword]));
        assert!(commit(11, unnamed, true).is_err());
        let (existing, items) = lookup(registration(12, "alice", NewPassword));
        assert_eq!(items.len(), 1);
        assert!(commit(13, existing, true).is_err());
        let (fill_only, _) = lookup(registration(14, "bob", NewPassword));
        assert!(matches!(
            commit(15, fill_only, false),
            Ok(WorkerReply::Done)
        ));
        let (first, items) = lookup(registration(16, "bob", NewPassword));
        assert_eq!(items, []);
        let (late, _) = lookup(registration(17, "bob", NewPassword));
        assert!(matches!(
            commit(18, first.clone(), true),
            Ok(WorkerReply::Done)
        ));
        assert!(commit(19, first, true).is_err());
        assert!(commit(20, late, true).is_err());
        for (seq, username, password) in [(21, "bob", "demo"), (22, "alice", "correct horse")] {
            assert!(matches!(
                request(
                    &service,
                    &manager,
                    WorkerAction::Lookup {
                        request: submitted(seq, username, password)
                    }
                ),
                Ok(WorkerReply::AlreadySaved)
            ));
        }
    }

    fn submitted(sequence: u32, username: &str, password: &str) -> Signed {
        signed(
            sequence,
            Action::Save {
                origin: "https://example.com".into(),
                document: "doc".into(),
                username: username.into(),
                password: WireSecret::new(password.as_bytes().to_vec()).unwrap(),
            },
        )
    }
    #[test]
    fn browser_saves_new_logins_only_after_manager_approval_and_suppresses_duplicates() {
        let (_dir, service, manager) = setup();
        let submission = submitted(1, "bob", "new password");
        assert!(
            request(
                &service,
                &manager,
                WorkerAction::Lookup {
                    request: submission.clone()
                }
            )
            .is_err()
        );
        request(
            &service,
            &manager,
            WorkerAction::Pair {
                key: submission.key.clone(),
            },
        )
        .unwrap();
        let WorkerReply::Candidates { ticket, candidates } = request(
            &service,
            &manager,
            WorkerAction::Lookup {
                request: submission.clone(),
            },
        )
        .unwrap() else {
            panic!("review");
        };
        assert_eq!(candidates, []);
        let save = WorkerAction::Save {
            ticket,
            candidate: None,
            request: submission,
        };
        assert!(matches!(
            request(&service, &manager, save.clone()).unwrap(),
            WorkerReply::Done
        ));
        assert!(request(&service, &manager, save).is_err());
        assert!(matches!(
            request(
                &service,
                &manager,
                WorkerAction::Lookup {
                    request: submitted(2, "bob", "new password")
                }
            )
            .unwrap(),
            WorkerReply::AlreadySaved
        ));
        let WorkerReply::Candidates { candidates, .. } = request(
            &service,
            &manager,
            WorkerAction::Lookup {
                request: signed(
                    3,
                    Action::Detect {
                        origin: "https://example.com".into(),
                        document: "doc".into(),
                    },
                ),
            },
        )
        .unwrap() else {
            panic!("saved login");
        };
        assert_eq!(candidates.len(), 2);
        assert!(candidates.iter().any(|c| c.username == "bob"));
    }
    #[test]
    #[allow(clippy::too_many_lines)] // Preserve the review/update/revocation sequence in one regression.
    fn browser_updates_only_the_reviewed_version_and_rechecks_pairing() {
        let (_dir, service, manager) = setup();
        let first = submitted(1, "alice", "replacement password");
        request(
            &service,
            &manager,
            WorkerAction::Pair {
                key: first.key.clone(),
            },
        )
        .unwrap();
        let review = |submission: Signed| {
            let WorkerReply::Candidates { ticket, candidates } = request(
                &service,
                &manager,
                WorkerAction::Lookup {
                    request: submission.clone(),
                },
            )
            .unwrap() else {
                panic!("review");
            };
            assert_eq!(candidates.len(), 1);
            WorkerAction::Save {
                ticket,
                candidate: Some(candidates[0].clone()),
                request: submission,
            }
        };
        let approved = review(first);
        let stale = review(submitted(2, "alice", "stale replacement"));
        request(&service, &manager, approved).unwrap();
        assert!(request(&service, &manager, stale).is_err());
        assert!(matches!(
            request(
                &service,
                &manager,
                WorkerAction::Lookup {
                    request: submitted(3, "alice", "replacement password")
                }
            )
            .unwrap(),
            WorkerReply::AlreadySaved
        ));
        let revoked = review(submitted(4, "alice", "revoked replacement"));
        request(
            &service,
            &manager,
            WorkerAction::Revoke {
                key: submitted(5, "alice", "unused").key.clone(),
            },
        )
        .unwrap();
        assert!(request(&service, &manager, revoked).is_err());
    }
    #[test]
    fn browser_reports_an_item_removed_during_review_as_changed() {
        let (_dir, service, manager) = setup();
        let detect = signed(
            1,
            Action::Detect {
                origin: "https://example.com".into(),
                document: "doc".into(),
            },
        );
        let key = detect.key.clone();
        request(&service, &manager, WorkerAction::Pair { key }).unwrap();
        let WorkerReply::Candidates { ticket, candidates } =
            request(&service, &manager, WorkerAction::Lookup { request: detect }).unwrap()
        else {
            panic!("candidate");
        };
        service
            .state
            .lock_live(Instant::now())
            .unwrap()
            .store()
            .delete(
                DocumentKind::LocalKeyring,
                crate::personal::PERSONAL_SECRET_NAMESPACE,
                &SecretAddress::new(&candidates[0].id, None).unwrap(),
                &Provenance::caller(&manager, None),
                100,
            )
            .unwrap();
        let confirmation = signed(
            2,
            Action::Confirm {
                nonce: ticket.clone(),
            },
        );
        let error = request(
            &service,
            &manager,
            WorkerAction::Release {
                ticket,
                candidate: candidates[0].clone(),
                confirmation,
            },
        )
        .unwrap_err();
        assert_eq!(error.code, VaultResponseErrorCode::Conflict);
    }
    fn signed(sequence: u32, action: Action) -> Signed {
        let key = SigningKey::from_bytes(&[11; 32]);
        let payload = serde_json::to_string(&Command {
            browser: None,
            version: 1,
            session: "a".repeat(64),
            sequence,
            action,
        })
        .unwrap();
        Signed {
            key: hex::encode(key.verifying_key().as_bytes()),
            signature: hex::encode(key.sign(payload.as_bytes()).to_bytes()),
            payload,
        }
    }
    fn request(
        service: &VaultService,
        caller: &CallerIdentity,
        action: WorkerAction,
    ) -> Result<WorkerReply, VaultResponseError> {
        service
            .handle(
                caller,
                VaultRequest::new(VaultAction::Browser { action }).unwrap(),
                100,
            )
            .result
            .map(|body| match body {
                VaultResponseBody::Browser { reply } => reply,
                _ => panic!("browser reply"),
            })
    }
    fn setup() -> (tempfile::TempDir, VaultService, CallerIdentity) {
        let (dir, service) = service(100, UnsealLeasePolicy::default());
        let caller = caller();
        service.authorize_permission_manager(&caller, 100).unwrap();
        let mut item = crate::personal::PersonalSecret::template(
            crate::personal::PersonalSecretKind::Login,
            "Example".into(),
        );
        for field in &mut item.sections[0].fields {
            field.value = serde_json::Value::String(
                match field.id.as_str() {
                    "username" => "alice",
                    "password" => "correct horse",
                    "url-0" => "https://example.com/login",
                    _ => "not-for-browser",
                }
                .into(),
            );
        }
        {
            let state = service.state.lock_live(Instant::now()).unwrap();
            state
                .store()
                .put_at(
                    DocumentKind::LocalKeyring,
                    crate::personal::PERSONAL_SECRET_NAMESPACE,
                    &SecretAddress::new(&item.id, None).unwrap(),
                    &item.encode().unwrap(),
                    None,
                    &Provenance::caller(&caller, None),
                    100,
                )
                .unwrap();
        }
        (dir, service, caller)
    }
    #[test]
    #[allow(clippy::too_many_lines)] // Exercise the complete authorization flow in one regression.
    fn browser_requires_manager_pairing_origin_and_single_use_release() {
        let (_dir, service, manager) = setup();
        let detection = signed(
            1,
            Action::Detect {
                origin: "https://example.com".into(),
                document: "doc".into(),
            },
        );
        let stranger =
            CallerIdentity::new(CallerPlatform::Linux, "uid:1000", "bridge", [8; 32], None)
                .unwrap();
        assert!(
            request(
                &service,
                &stranger,
                WorkerAction::Pair {
                    key: detection.key.clone()
                }
            )
            .is_err()
        );
        assert!(
            request(
                &service,
                &manager,
                WorkerAction::Lookup {
                    request: detection.clone()
                }
            )
            .is_err()
        );
        request(
            &service,
            &manager,
            WorkerAction::Pair {
                key: detection.key.clone(),
            },
        )
        .unwrap();
        let wrong = signed(
            2,
            Action::Detect {
                origin: "https://evil.example.com".into(),
                document: "doc".into(),
            },
        );
        assert!(
            matches!(request(&service,&manager,WorkerAction::Lookup{request:wrong}).unwrap(),WorkerReply::Candidates{candidates,..} if candidates.is_empty())
        );
        let WorkerReply::Candidates {
            ticket,
            mut candidates,
        } = request(
            &service,
            &manager,
            WorkerAction::Lookup {
                request: detection.clone(),
            },
        )
        .unwrap()
        else {
            panic!("candidates")
        };
        assert_eq!(candidates.len(), 1);
        assert_eq!(candidates[0].username, "alice");
        assert!(
            !serde_json::to_string(&candidates)
                .unwrap()
                .contains("correct horse")
        );
        assert!(
            request(
                &service,
                &manager,
                WorkerAction::Lookup {
                    request: detection.clone()
                }
            )
            .is_err()
        );
        let release = WorkerAction::Release {
            ticket: ticket.clone(),
            candidate: candidates.remove(0),
            confirmation: signed(3, Action::Confirm { nonce: ticket }),
        };
        assert!(request(&service, &stranger, release.clone()).is_err());
        match request(&service, &manager, release.clone()).unwrap() {
            WorkerReply::Fill { username, password } => {
                assert_eq!(username.expose(), b"alice");
                assert_eq!(password.expose(), b"correct horse");
            }
            _ => panic!("fill"),
        }
        assert!(request(&service, &manager, release).is_err());
        request(
            &service,
            &manager,
            WorkerAction::Revoke {
                key: detection.key.clone(),
            },
        )
        .unwrap();
        let next = signed(
            4,
            Action::Detect {
                origin: "https://example.com".into(),
                document: "doc".into(),
            },
        );
        assert!(request(&service, &manager, WorkerAction::Lookup { request: next }).is_err());
    }
    #[test]
    fn browser_candidates_hide_concealed_usernames_but_still_fill_them() {
        let (_dir, service, manager) = setup();
        let detection = |sequence| {
            signed(
                sequence,
                Action::Detect {
                    origin: "https://example.com".into(),
                    document: "doc".into(),
                },
            )
        };
        request(
            &service,
            &manager,
            WorkerAction::Pair {
                key: detection(1).key.clone(),
            },
        )
        .unwrap();
        let (_, candidates) = review(&service, &manager, &detection(1));
        let mut item = stored(&service, &candidates[0].id);
        item.sections[0].fields[0].concealed = true;
        {
            let state = service.state.lock_live(Instant::now()).unwrap();
            state
                .store()
                .put_at(
                    DocumentKind::LocalKeyring,
                    crate::personal::PERSONAL_SECRET_NAMESPACE,
                    &SecretAddress::new(&item.id, None).unwrap(),
                    &item.encode().unwrap(),
                    None,
                    &Provenance::caller(&manager, None),
                    100,
                )
                .unwrap();
        }
        let (ticket, mut candidates) = review(&service, &manager, &detection(2));
        assert_eq!(candidates.len(), 1);
        assert_eq!(candidates[0].username, "");
        assert!(
            !serde_json::to_string(&candidates)
                .unwrap()
                .contains("alice")
        );
        match request(
            &service,
            &manager,
            WorkerAction::Release {
                ticket: ticket.clone(),
                candidate: candidates.remove(0),
                confirmation: signed(3, Action::Confirm { nonce: ticket }),
            },
        )
        .unwrap()
        {
            WorkerReply::Fill { username, .. } => assert_eq!(username.expose(), b"alice"),
            _ => panic!("fill"),
        }
    }
    fn one_time(sequence: u32) -> Signed {
        signed(
            sequence,
            Action::OneTime {
                origin: "https://example.com".into(),
            },
        )
    }
    fn code(secret: &str) -> OneTimePassword {
        OneTimePassword {
            link: format!("otpauth://totp/Example:bob?secret={secret}"),
            issuer: Some("Example".into()),
            account: Some("bob".into()),
        }
    }
    fn review(
        service: &VaultService,
        manager: &CallerIdentity,
        submission: &Signed,
    ) -> (String, Vec<crate::browser::Candidate>) {
        let WorkerReply::Candidates { ticket, candidates } = request(
            service,
            manager,
            WorkerAction::Lookup {
                request: submission.clone(),
            },
        )
        .unwrap() else {
            panic!("review");
        };
        (ticket, candidates)
    }
    fn stored(service: &VaultService, id: &str) -> crate::personal::PersonalSecret {
        let state = service.state.lock_live(Instant::now()).unwrap();
        let bytes = state
            .store()
            .get_at(
                DocumentKind::LocalKeyring,
                crate::personal::PERSONAL_SECRET_NAMESPACE,
                &SecretAddress::new(id, None).unwrap(),
                100,
            )
            .unwrap()
            .unwrap();
        crate::personal::PersonalSecret::decode_current(&bytes).unwrap()
    }
    fn paired_for_one_time() -> (tempfile::TempDir, VaultService, CallerIdentity) {
        let (dir, service, manager) = setup();
        request(
            &service,
            &manager,
            WorkerAction::Pair {
                key: one_time(1).key.clone(),
            },
        )
        .unwrap();
        (dir, service, manager)
    }
    #[test]
    fn browser_one_time_passwords_go_only_to_the_reviewed_version_of_a_login() {
        let (_dir, service, manager) = paired_for_one_time();
        let first = one_time(1);
        let (ticket, mut candidates) = review(&service, &manager, &first);
        assert_eq!(candidates.len(), 1);
        assert!(candidates[0].one_time);
        let alice = candidates.remove(0);
        request(
            &service,
            &manager,
            WorkerAction::SaveOneTime {
                ticket,
                candidate: Some(alice.clone()),
                request: first,
                one_time: code("JBSWY3DPEHPK3PXP"),
            },
        )
        .unwrap();
        let saved = stored(&service, &alice.id);
        assert_eq!(
            saved.one_time_password(),
            Some("otpauth://totp/Example:bob?secret=JBSWY3DPEHPK3PXP")
        );
        assert_eq!(saved.username(), Some("alice"));
        let (ticket, candidates) = review(&service, &manager, &one_time(2));
        assert!(
            request(
                &service,
                &manager,
                WorkerAction::Release {
                    ticket: ticket.clone(),
                    candidate: candidates[0].clone(),
                    confirmation: signed(3, Action::Confirm { nonce: ticket }),
                }
            )
            .is_err()
        );
        let stale = one_time(4);
        let (ticket, _) = review(&service, &manager, &stale);
        assert!(
            request(
                &service,
                &manager,
                WorkerAction::SaveOneTime {
                    ticket,
                    candidate: Some(alice),
                    request: stale,
                    one_time: code("GEZDGNBVGY3TQOJQ"),
                }
            )
            .is_err()
        );
    }
    #[test]
    fn browser_one_time_passwords_without_a_login_start_one_named_after_the_issuer() {
        let (_dir, service, manager) = paired_for_one_time();
        let submission = one_time(1);
        let (ticket, _) = review(&service, &manager, &submission);
        request(
            &service,
            &manager,
            WorkerAction::SaveOneTime {
                ticket,
                candidate: None,
                request: submission,
                one_time: code("GEZDGNBVGY3TQOJQ"),
            },
        )
        .unwrap();
        let (_, candidates) = review(
            &service,
            &manager,
            &signed(
                2,
                Action::Detect {
                    origin: "https://example.com".into(),
                    document: "doc".into(),
                },
            ),
        );
        assert!(candidates.iter().all(|c| !c.one_time));
        let bob = candidates.iter().find(|c| c.username == "bob").unwrap();
        assert_eq!(bob.title, "Example");
        assert_eq!(
            stored(&service, &bob.id).one_time_password(),
            Some("otpauth://totp/Example:bob?secret=GEZDGNBVGY3TQOJQ")
        );
    }
    #[test]
    fn browser_one_time_passwords_never_name_a_login_after_overlong_labels() {
        let (_dir, service, manager) = paired_for_one_time();
        let submission = one_time(1);
        let (ticket, _) = review(&service, &manager, &submission);
        let mut long = code("GEZDGNBVGY3TQOJQ");
        long.issuer = Some("x".repeat(600));
        long.account = Some("y".repeat(600));
        request(
            &service,
            &manager,
            WorkerAction::SaveOneTime {
                ticket,
                candidate: None,
                request: submission,
                one_time: long,
            },
        )
        .unwrap();
        let (_, candidates) = review(
            &service,
            &manager,
            &signed(
                2,
                Action::Detect {
                    origin: "https://example.com".into(),
                    document: "doc".into(),
                },
            ),
        );
        assert!(
            candidates
                .iter()
                .any(|c| c.title == "https://example.com" && c.username.is_empty())
        );
    }
    #[test]
    fn browser_rechecks_revocation_before_release() {
        let (_dir, service, manager) = setup();
        let detection = signed(
            1,
            Action::Detect {
                origin: "https://example.com".into(),
                document: "doc".into(),
            },
        );
        request(
            &service,
            &manager,
            WorkerAction::Pair {
                key: detection.key.clone(),
            },
        )
        .unwrap();
        let WorkerReply::Candidates {
            ticket,
            mut candidates,
        } = request(
            &service,
            &manager,
            WorkerAction::Lookup {
                request: detection.clone(),
            },
        )
        .unwrap()
        else {
            panic!("candidates")
        };
        request(
            &service,
            &manager,
            WorkerAction::Revoke {
                key: detection.key.clone(),
            },
        )
        .unwrap();
        assert!(
            request(
                &service,
                &manager,
                WorkerAction::Release {
                    ticket: ticket.clone(),
                    candidate: candidates.remove(0),
                    confirmation: signed(2, Action::Confirm { nonce: ticket })
                }
            )
            .is_err()
        );
    }
}

#[test]
fn legacy_project_grants_still_cover_multiple_entries() {
    use super::super::grant::{GrantRequirement, require_grant_until};
    let (_directory, service) = service(100, UnsealLeasePolicy::default());
    let peer = caller();
    let state = service.state.lock_live(Instant::now()).unwrap();
    for scope in [
        DocumentKind::SecretSpecProviderCache,
        DocumentKind::LinuxSecretService,
    ] {
        store_grant(
            state.store(),
            &peer,
            GrantTarget::Project {
                scope,
                namespace: b"demo",
                project: "demo",
                base_dir: None,
            },
            [GrantPermission::Get],
            None,
            100,
        )
        .unwrap();
        for key in ["first", "second"] {
            let address = if scope == DocumentKind::LinuxSecretService {
                SecretAddress::new(key, None).unwrap()
            } else {
                SecretAddress::secret_spec(project_key("demo", key)).unwrap()
            };
            require_grant_until(
                state.store(),
                &peer,
                GrantRequirement {
                    scope,
                    namespace: Some(b"demo"),
                    address: Some(&address),
                    project: Some("demo"),
                    base_dir: None,
                    permission: GrantPermission::Get,
                },
                101,
            )
            .unwrap();
        }
    }
}

fn cache_write(project: &str, value: &[u8]) -> VaultRequest {
    VaultRequest::new_with_application(
        VaultAction::PutCache {
            project: project.to_owned(),
            address: project_address(project),
            value: WireSecret::new(value.to_vec()).unwrap(),
            evict_at: None,
        },
        VaultApplicationContext::new(Some(project.to_owned()), None, None, None).unwrap(),
    )
    .unwrap()
}

fn listed_permissions(
    service: &VaultService,
    manager: &CallerIdentity,
    now: u64,
) -> Vec<Permission> {
    let listed = service.handle(
        manager,
        VaultRequest::new(VaultAction::ListPermissions).unwrap(),
        now,
    );
    let Ok(VaultResponseBody::Permissions { permissions, .. }) = listed.result else {
        panic!("expected permissions");
    };
    permissions
}

/// Approve the only pending permission, signed for `single_use`.
fn approve_only_pending(
    directory: &tempfile::TempDir,
    service: &VaultService,
    manager: &CallerIdentity,
    single_use: bool,
    now: u64,
) -> Result<VaultResponseBody, VaultResponseError> {
    let permissions = listed_permissions(service, manager, now);
    let [permission] = permissions.as_slice() else {
        panic!("expected one permission, got {permissions:?}");
    };
    let PermissionState::Pending { challenge, .. } = &permission.state else {
        panic!("expected a pending permission");
    };
    let signature = Vault::unseal_for_test(&directory.path().join("factorseal"))
        .unwrap()
        .sign_permission_approval(&permission.id, challenge, None, single_use)
        .unwrap();
    service
        .handle(
            manager,
            VaultRequest::new(VaultAction::ApprovePermission {
                id: permission.id.clone(),
                signature,
                duration_seconds: None,
                single_use,
            })
            .unwrap(),
            now,
        )
        .result
}

#[test]
fn single_use_write_permission_allows_exactly_one_write() {
    let now = wall_clock();
    let (directory, service) = service(now, UnsealLeasePolicy::default());
    let provider = caller();
    let manager = permission_manager();
    service.authorize_permission_manager(&manager, now).unwrap();
    let asked = service.handle(&provider, cache_write("demo", b"first"), now + 1);
    assert!(asked.result.unwrap_err().interaction.is_some());

    assert!(matches!(
        approve_only_pending(&directory, &service, &manager, true, now + 2),
        Ok(VaultResponseBody::PermissionChanged {
            status: PermissionChange::Granted
        })
    ));
    let permissions = listed_permissions(&service, &manager, now + 3);
    // The approval samples the request clock again after authorization.
    let [permission] = permissions.as_slice() else {
        panic!("expected one permission, got {permissions:?}");
    };
    let PermissionState::Granted {
        single_use: true,
        expires_at: Some(deadline),
        granted_at,
    } = permission.state
    else {
        panic!("expected an expiring single-use grant");
    };
    assert_eq!(deadline, granted_at + SINGLE_USE_GRANT_SECONDS);

    let written = service.handle(&provider, cache_write("demo", b"first"), granted_at + 1);
    assert!(matches!(written.result, Ok(VaultResponseBody::Stored)));
    assert!(
        listed_permissions(&service, &manager, granted_at + 2).is_empty(),
        "the write spent the permission"
    );
    let second = service.handle(&provider, cache_write("demo", b"second"), granted_at + 3);
    assert!(second.result.unwrap_err().interaction.is_some());

    // Spending it was persisted: sealing and reopening does not bring it back.
    let service = reopen_after_seal(&directory, service, granted_at + 4);
    service
        .authorize_permission_manager(&manager, granted_at + 5)
        .unwrap();
    assert_eq!(pending_ids(&service, &manager, granted_at + 5).len(), 1);
    assert!(
        listed_permissions(&service, &manager, granted_at + 5)
            .iter()
            .all(|permission| matches!(permission.state, PermissionState::Pending { .. }))
    );
    let after_reopen = service.handle(&provider, cache_write("demo", b"second"), granted_at + 6);
    assert!(after_reopen.result.unwrap_err().interaction.is_some());
    // Reads never had a permission, and a single-use write grant is not one.
    let read = service.handle(&provider, cache_request("demo"), granted_at + 7);
    assert!(read.result.unwrap_err().interaction.is_some());
}

#[test]
fn unused_single_use_write_permission_expires() {
    let now = wall_clock();
    let (directory, service) = service(now, UnsealLeasePolicy::default());
    let provider = caller();
    let manager = permission_manager();
    service.authorize_permission_manager(&manager, now).unwrap();
    let asked = service.handle(&provider, cache_write("demo", b"late"), now + 1);
    assert!(asked.result.unwrap_err().interaction.is_some());
    approve_only_pending(&directory, &service, &manager, true, now + 2).unwrap();
    let permissions = listed_permissions(&service, &manager, now + 3);
    let [permission] = permissions.as_slice() else {
        panic!("expected one permission, got {permissions:?}");
    };
    let PermissionState::Granted {
        single_use: true,
        expires_at: Some(deadline),
        ..
    } = permission.state
    else {
        panic!("expected an expiring single-use grant");
    };

    let late = service.handle(&provider, cache_write("demo", b"late"), deadline);
    assert!(late.result.unwrap_err().interaction.is_some());
}

#[test]
fn single_use_approval_is_signed_and_only_for_secretspec_writes() {
    let now = wall_clock();
    let (directory, service) = service(now, UnsealLeasePolicy::default());
    let provider = caller();
    let manager = permission_manager();
    service.authorize_permission_manager(&manager, now).unwrap();

    // A signature for a lasting approval cannot be replayed as single-use,
    // nor the other way round.
    let asked = service.handle(&provider, cache_write("demo", b"value"), now + 1);
    assert!(asked.result.unwrap_err().interaction.is_some());
    let permissions = listed_permissions(&service, &manager, now + 2);
    let PermissionState::Pending { challenge, .. } = &permissions[0].state else {
        panic!("expected a pending permission");
    };
    let unsealed = Vault::unseal_for_test(&directory.path().join("factorseal")).unwrap();
    for (signed_single_use, sent_single_use) in [(false, true), (true, false)] {
        let signature = unsealed
            .sign_permission_approval(&permissions[0].id, challenge, None, signed_single_use)
            .unwrap();
        let approved = service.handle(
            &manager,
            VaultRequest::new(VaultAction::ApprovePermission {
                id: permissions[0].id.clone(),
                signature,
                duration_seconds: None,
                single_use: sent_single_use,
            })
            .unwrap(),
            now + 3,
        );
        assert!(approved.result.is_err());
    }
    assert!(
        unsealed
            .sign_permission_approval(&permissions[0].id, challenge, Some(60), true)
            .is_err()
    );
    let with_duration = service.handle(
        &manager,
        VaultRequest::new(VaultAction::ApprovePermission {
            id: permissions[0].id.clone(),
            signature: vec![1],
            duration_seconds: Some(60),
            single_use: true,
        })
        .unwrap(),
        now + 3,
    );
    assert!(with_duration.result.is_err());
    assert_eq!(pending_ids(&service, &manager, now + 4).len(), 1);

    // A read cannot be approved for one use: only a write spends the grant.
    let (read_directory, reads) = self::service(now, UnsealLeasePolicy::default());
    reads.authorize_permission_manager(&manager, now).unwrap();
    let read = reads.handle(&provider, cache_request("demo"), now + 1);
    assert!(read.result.unwrap_err().interaction.is_some());
    assert!(approve_only_pending(&read_directory, &reads, &manager, true, now + 2).is_err());
    assert_eq!(pending_ids(&reads, &manager, now + 3).len(), 1);
}

#[test]
fn an_expiring_cache_write_is_marked_so_prompts_do_not_default_to_once() {
    let now = wall_clock();
    let (_directory, service) = service(now, UnsealLeasePolicy::default());
    let provider = caller();
    let manager = permission_manager();
    service.authorize_permission_manager(&manager, now).unwrap();
    let expiring = VaultRequest::new_with_application(
        VaultAction::PutCache {
            project: "demo".to_owned(),
            address: project_address("demo"),
            value: WireSecret::new(b"cached".to_vec()).unwrap(),
            evict_at: Some(now + 30),
        },
        VaultApplicationContext::new(Some("demo".to_owned()), None, None, None).unwrap(),
    )
    .unwrap();
    let asked = service.handle(&provider, expiring, now + 1);
    assert!(asked.result.unwrap_err().interaction.is_some());
    let plain = service.handle(&provider, cache_write("demo", b"typed"), now + 2);
    assert!(plain.result.unwrap_err().interaction.is_some());

    // Two separate requests: one expiring, one not.
    let permissions = listed_permissions(&service, &manager, now + 3);
    assert_eq!(permissions.len(), 2);
    let expiring = permissions
        .iter()
        .find(|permission| {
            matches!(
                permission.state,
                PermissionState::Pending {
                    expiring_write: true,
                    ..
                }
            )
        })
        .expect("the cache write is marked");
    assert!(expiring.allows_single_use() && !expiring.defaults_to_single_use());
    let plain = permissions
        .iter()
        .find(|permission| permission.id != expiring.id)
        .unwrap();
    assert!(plain.defaults_to_single_use());
}

fn assert_import_version_is_checked(
    service: &VaultService,
    manager: &CallerIdentity,
    item: &crate::personal::PersonalSecret,
    source: &VaultEntryMetadata,
) {
    use crate::personal::PersonalSecret;
    let current_version = crate::vault::import_entry_version(&item.encode().unwrap(), None);
    let mut replacement = PersonalSecret::decode_current(&item.encode().unwrap()).unwrap();
    replacement.title = "Stale replacement".into();
    let response = service.handle(
        manager,
        VaultRequest::new(VaultAction::ImportVaultEntry {
            entry: source.clone(),
            value: WireSecret::new(replacement.encode().unwrap().to_vec()).unwrap(),
            evict_at: None,
            replace_existing: true,
            expected_version: Some([0; 32]),
        })
        .unwrap(),
        101,
    );
    assert_eq!(
        response.result.unwrap_err().code,
        VaultResponseErrorCode::Conflict
    );
    let response = service.handle(
        manager,
        VaultRequest::new(VaultAction::ImportVaultEntry {
            entry: source.clone(),
            value: WireSecret::new(item.encode().unwrap().to_vec()).unwrap(),
            evict_at: None,
            replace_existing: true,
            expected_version: Some(current_version),
        })
        .unwrap(),
        101,
    );
    assert!(matches!(
        response.result,
        Ok(VaultResponseBody::VaultEntryImported {
            status: VaultEntryImportStatus::Replaced
        })
    ));
}
