use super::*;
use crate::personal::sync::CiphertextSpool;
use crate::vault::{SecretAddress, UnsealLeasePolicy, Vault, VaultService, VaultStore};

struct Device {
    dir: tempfile::TempDir,
    store: VaultStore,
}
impl Device {
    fn new() -> Self {
        Self::with_vault(Vault::create_for_test)
    }

    fn with_vault(
        create: impl FnOnce(&std::path::Path) -> VaultResult<crate::UnsealedVault>,
    ) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("vault");
        let store = VaultStore::open(&root, create(&root).unwrap()).unwrap();
        Self { dir, store }
    }
    fn restart(&mut self) {
        self.store.seal();
        let root = self.dir.path().join("vault");
        self.store = VaultStore::open(&root, Vault::unseal_for_test(&root).unwrap()).unwrap();
    }
    fn identity(&self) -> MemberPublicKeys {
        let SyncReply::Identity(keys) = self.store.personal_sync(SyncCommand::Identity).unwrap()
        else {
            panic!()
        };
        keys
    }
    fn configure(&self, membership: &Membership) {
        self.store
            .personal_sync(SyncCommand::Configure(membership.clone()))
            .unwrap();
    }
    fn put(&self, item: &PersonalSecret) {
        self.store
            .put_at(
                DocumentKind::LocalKeyring,
                PERSONAL_SECRET_NAMESPACE,
                &SecretAddress::new(&item.id, None).unwrap(),
                &item.encode().unwrap(),
                None,
                &Provenance::Redacted,
                10,
            )
            .unwrap();
    }
    fn read(&self, id: &str) -> VaultResult<Option<PersonalSecret>> {
        self.store
            .get_at(
                DocumentKind::LocalKeyring,
                PERSONAL_SECRET_NAMESPACE,
                &SecretAddress::new(id, None).unwrap(),
                10,
            )?
            .map(|bytes| {
                PersonalSecret::decode_current(bytes.as_slice()).map_err(|_| VaultError::Conflict)
            })
            .transpose()
    }
    fn prepare(&self) -> Vec<u8> {
        let SyncReply::Prepared(Some((bytes, _))) =
            self.store.personal_sync(SyncCommand::Prepare).unwrap()
        else {
            panic!()
        };
        bytes
    }
    fn stored(&self, bytes: &[u8], membership: &Membership) {
        let id = VerifiedPacket::verify(bytes, membership).unwrap().id();
        self.store.personal_sync(SyncCommand::Stored(id)).unwrap();
    }
    fn receive(&self, bytes: &[u8]) -> ReceiveOutcome {
        let SyncReply::Received(outcome) = self
            .store
            .personal_sync(SyncCommand::Receive(bytes.to_vec()))
            .unwrap()
        else {
            panic!()
        };
        outcome
    }
    fn status(&self) -> SyncStatus {
        let SyncReply::Status(status) = self.store.personal_sync(SyncCommand::Status).unwrap()
        else {
            panic!()
        };
        status
    }
    fn service(&self) -> VaultService {
        VaultService::new(self.store.clone(), 10, UnsealLeasePolicy::default()).unwrap()
    }
}

fn group(devices: &[&Device]) -> Membership {
    Membership::new(
        [7; 16],
        1,
        devices.iter().map(|device| device.identity()).collect(),
    )
    .unwrap()
}

#[test]
fn real_vault_edits_cross_a_locked_courier_and_apply_after_restart() {
    let mut a = Device::new();
    let b = Device::new();
    let mut c = Device::new();
    let membership = group(&[&a, &b, &c]);
    for device in [&a, &b, &c] {
        device.configure(&membership);
    }
    let identity = a.identity();
    a.restart();
    assert_eq!(a.identity(), identity);
    let mut item = PersonalSecret::generic("My password".into(), "first".into());
    a.put(&item);
    a.store
        .put_at(
            DocumentKind::LocalKeyring,
            b"device-only",
            &SecretAddress::new("factor", None).unwrap(),
            b"never replicate",
            None,
            &Provenance::Redacted,
            10,
        )
        .unwrap();
    let first = a.prepare();
    a.restart(); // Crash after vault preparation, before the spool received bytes.
    assert_eq!(a.prepare(), first);
    item.title = "Renamed while publication was pending".into();
    a.put(&item);
    assert_eq!(
        a.prepare(),
        first,
        "retry must not re-encrypt or change an already prepared packet"
    );
    a.store.seal();
    b.store.seal();
    let courier = b.dir.path().join("ciphertext");
    let id = {
        let mut spool = CiphertextSpool::open(&courier, 8 * 1024 * 1024).unwrap();
        spool.put(&first, &membership).unwrap()
    };
    c.restart();
    let spool = CiphertextSpool::open(&courier, 8 * 1024 * 1024).unwrap();
    let packet = spool.get(id, &membership).unwrap();
    assert_eq!(packet.as_bytes(), first);
    assert_eq!(
        c.service()
            .apply_personal_sync(&spool, None, 1)
            .unwrap()
            .applied,
        1
    );
    assert_eq!(c.status().applied_packets, 1);
    assert_eq!(c.read(&item.id).unwrap().unwrap().title, "My password");
    c.restart();
    assert_eq!(c.receive(&first), ReceiveOutcome::Duplicate);
    a.restart(); // Crash after spool fsync, before vault publication confirmation.
    assert_eq!(a.prepare(), first);
    a.stored(&first, &membership);
    assert_eq!(
        a.status().pending_publications,
        1,
        "old receipt must not clear a newer edit"
    );
    let second = a.prepare();
    a.stored(&second, &membership);
    assert_eq!(a.status().pending_publications, 0);
    assert_eq!(c.receive(&second), ReceiveOutcome::Applied);
    assert_eq!(c.receive(&first), ReceiveOutcome::Duplicate);
    assert_eq!(c.read(&item.id).unwrap().unwrap(), item);
    assert!(
        c.store
            .get_at(
                DocumentKind::LocalKeyring,
                b"device-only",
                &SecretAddress::new("factor", None).unwrap(),
                10
            )
            .unwrap()
            .is_none()
    );
    a.store
        .delete(
            DocumentKind::LocalKeyring,
            PERSONAL_SECRET_NAMESPACE,
            &SecretAddress::new(&item.id, None).unwrap(),
            &Provenance::Redacted,
            10,
        )
        .unwrap();
    let deleted = a.prepare();
    assert_eq!(c.receive(&deleted), ReceiveOutcome::Applied);
    c.restart();
    assert_eq!(c.receive(&second), ReceiveOutcome::Duplicate);
    assert!(c.read(&item.id).unwrap().is_none());
    assert_eq!(
        c.status().pending_publications,
        0,
        "received revisions are forwarded as ciphertext, not reauthored"
    );
}

#[test]
fn a_checked_write_from_a_stale_copy_keeps_a_synced_change() {
    use crate::vault::{
        CallerIdentity, CallerPlatform, GrantPermission, VaultAction, VaultMutation, VaultRequest,
        VaultResponseBody, VaultResponseErrorCode, WireSecret, WireSecretAddress,
    };
    use sha2::{Digest as _, Sha256};

    let a = Device::new();
    let b = Device::new();
    let membership = group(&[&a, &b]);
    a.configure(&membership);
    b.configure(&membership);
    let mut item = PersonalSecret::generic("Login".into(), "old password".into());
    a.put(&item);
    let created = a.prepare();
    a.stored(&created, &membership);
    assert_eq!(b.receive(&created), ReceiveOutcome::Applied);
    let service = b.service();
    let desktop = CallerIdentity::new(
        CallerPlatform::Linux,
        "uid:1000",
        "com.cachix.factorseal.desktop",
        [7; 32],
        None,
    )
    .unwrap();
    service
        .authorize_namespace(
            &desktop,
            PERSONAL_SECRET_NAMESPACE,
            [GrantPermission::Get, GrantPermission::Put],
            None,
            10,
        )
        .unwrap();
    let id = item.id.clone();
    let address = || WireSecretAddress::new(id.clone(), None);
    let open = || {
        let request = VaultRequest::new(VaultAction::Get {
            namespace: PERSONAL_SECRET_NAMESPACE.to_vec(),
            address: address(),
        })
        .unwrap();
        let Ok(VaultResponseBody::Secret { value: Some(value) }) =
            service.handle(&desktop, request, 10).result
        else {
            panic!("missing item")
        };
        value.expose().to_vec()
    };
    let favorite = |opened: &[u8]| {
        let mut favorite = PersonalSecret::decode_current(opened).unwrap();
        favorite.favorite = true;
        let request = VaultRequest::new(VaultAction::Mutate {
            namespace: PERSONAL_SECRET_NAMESPACE.to_vec(),
            mutations: vec![
                VaultMutation::Check {
                    address: address(),
                    expected_sha256: Some(Sha256::digest(opened).into()),
                },
                VaultMutation::Put {
                    address: address(),
                    value: WireSecret::new(favorite.encode().unwrap().to_vec()).unwrap(),
                    evict_at: None,
                },
            ],
        })
        .unwrap();
        service.handle(&desktop, request, 10).result
    };
    let stale = open();
    item.sections[0].fields[0].value = "new password".into();
    a.put(&item);
    let changed = a.prepare();
    a.stored(&changed, &membership);
    assert_eq!(b.receive(&changed), ReceiveOutcome::Applied);
    assert_eq!(
        favorite(&stale).unwrap_err().code,
        VaultResponseErrorCode::Conflict
    );
    assert_eq!(b.read(&item.id).unwrap().unwrap(), item);
    assert!(matches!(favorite(&open()), Ok(VaultResponseBody::Mutated)));
    let saved = b.read(&item.id).unwrap().unwrap();
    assert!(saved.favorite);
    assert_eq!(saved.sections[0].fields[0].text(), Some("new password"));
}

#[test]
fn concurrent_edit_delete_is_preserved_and_explicit_resolution_converges() {
    let a = Device::new();
    let mut b = Device::new();
    let membership = group(&[&a, &b]);
    a.configure(&membership);
    b.configure(&membership);
    let mut item = PersonalSecret::generic("Original".into(), "secret".into());
    a.put(&item);
    let original = a.prepare();
    a.stored(&original, &membership);
    b.receive(&original);
    item.title = "A's offline edit".into();
    a.put(&item);
    b.store
        .delete(
            DocumentKind::LocalKeyring,
            PERSONAL_SECRET_NAMESPACE,
            &SecretAddress::new(&item.id, None).unwrap(),
            &Provenance::Redacted,
            10,
        )
        .unwrap();
    let edit = a.prepare();
    a.stored(&edit, &membership);
    let deleted = b.prepare();
    b.stored(&deleted, &membership);
    assert_eq!(a.receive(&deleted), ReceiveOutcome::Conflict);
    assert_eq!(b.receive(&edit), ReceiveOutcome::Conflict);
    b.restart();
    assert!(matches!(b.read(&item.id), Err(VaultError::Conflict)));
    assert_eq!(b.status().conflicted_items, 1);
    assert_eq!(b.status().conflict_packets, 1);
    assert_eq!(
        b.store.list_vault_entries(None, 8, 10).unwrap().items.len(),
        1
    );
    assert!(
        b.store
            .put_at(
                DocumentKind::LocalKeyring,
                PERSONAL_SECRET_NAMESPACE,
                &SecretAddress::new(&item.id, None).unwrap(),
                &item.encode().unwrap(),
                None,
                &Provenance::Redacted,
                10
            )
            .is_err()
    );
    let service = b.service();
    let choices = service.personal_sync_conflicts(&item.id).unwrap();
    assert_eq!(choices.values.len(), 2);
    assert!(choices.values.iter().any(Option::is_none));
    assert!(
        choices
            .values
            .iter()
            .any(|choice| choice.as_ref() == Some(&item))
    );
    let expected = choices.heads;
    assert!(
        service
            .resolve_personal_sync(&item.id, &expected[..1].to_vec(), None)
            .is_err()
    );
    service
        .resolve_personal_sync(&item.id, &expected, None)
        .unwrap();
    assert_eq!(b.status().conflicted_items, 0);
    assert_eq!(b.status().conflict_packets, 0);
    let resolution = b.prepare();
    assert_eq!(a.receive(&resolution), ReceiveOutcome::Applied);
    assert!(a.read(&item.id).unwrap().is_none());
    assert_eq!(a.status().conflicted_items, 0);
    assert_eq!(a.receive(&edit), ReceiveOutcome::Duplicate);
    assert_eq!(b.receive(&deleted), ReceiveOutcome::Duplicate);
    assert!(a.read(&item.id).unwrap().is_none());
}

#[test]
fn spool_failure_preserves_pending_publication_and_sealing_blocks_sync() {
    let mut a = Device::new();
    let membership = group(&[&a]);
    a.configure(&membership);
    let item = PersonalSecret::generic("Secret".into(), "value".into());
    a.put(&item);
    let tiny_path = a.dir.path().join("tiny");
    let mut tiny = CiphertextSpool::open(&tiny_path, 1).unwrap();
    let service = a.service();
    assert!(service.publish_personal_sync(&mut tiny, 1).is_err());
    let before = service.personal_sync_status().unwrap();
    assert_eq!(before.pending_publications, 1);
    assert!(before.prepared_packet.is_some());
    drop(service);
    a.restart();
    let mut spool = CiphertextSpool::open(&a.dir.path().join("spool"), 4 * 1024 * 1024).unwrap();
    let service = a.service();
    assert_eq!(service.publish_personal_sync(&mut spool, 1).unwrap(), 1);
    assert_eq!(
        spool.inventory(None, 8).unwrap(),
        vec![before.prepared_packet.unwrap()]
    );
    assert_eq!(
        service.personal_sync_status().unwrap().pending_publications,
        0
    );
    assert_eq!(service.publish_personal_sync(&mut spool, 1).unwrap(), 0);
    assert!(service.receive_personal_sync(b"untrusted garbage").is_err());
    assert!(
        !a.store.is_sealed(),
        "remote garbage is not a local integrity failure"
    );
    a.store.seal();
    assert!(service.personal_sync_identity().is_err());
    assert!(service.personal_sync_status().is_err());
}

#[test]
fn membership_changes_republish_current_heads_and_reject_stale_packets() {
    let a = Device::new();
    let b = Device::new();
    let initial = group(&[&a]);
    a.configure(&initial);
    let item = PersonalSecret::generic("Secret".into(), "value".into());
    a.put(&item);
    let old = a.prepare();
    a.stored(&old, &initial);
    let next = Membership::new(initial.group(), 2, vec![a.identity(), b.identity()]).unwrap();
    a.configure(&next);
    b.configure(&next);
    assert!(
        a.store
            .personal_sync(SyncCommand::Configure(initial))
            .is_err()
    );
    assert!(a.store.personal_sync(SyncCommand::Receive(old)).is_err());
    assert_eq!(a.status().pending_publications, 1);
    let packet = a.prepare();
    assert_eq!(b.receive(&packet), ReceiveOutcome::Applied);
    assert_eq!(b.read(&item.id).unwrap().unwrap(), item);
}

#[test]
fn history_capacity_failure_keeps_the_previous_value_and_publication() {
    let a = Device::new();
    let membership = group(&[&a]);
    a.configure(&membership);
    let mut item = PersonalSecret::generic("First".into(), "x".repeat(300_000));
    a.put(&item);
    item.title = "Second".into();
    a.put(&item);
    let prepared = a.prepare();
    item.title = "Must not commit".into();
    assert!(
        a.store
            .put_at(
                DocumentKind::LocalKeyring,
                PERSONAL_SECRET_NAMESPACE,
                &SecretAddress::new(&item.id, None).unwrap(),
                &item.encode().unwrap(),
                None,
                &Provenance::Redacted,
                10
            )
            .is_err()
    );
    assert_eq!(a.read(&item.id).unwrap().unwrap().title, "Second");
    assert_eq!(a.prepare(), prepared);
}

#[test]
#[allow(clippy::too_many_lines)]
fn pairing_survives_restart_and_pins_membership_before_publication() {
    use super::pairing::PairingCommand as P;
    let mut a = Device::new();
    let mut b = Device::new();
    let item = PersonalSecret::generic("Sync account".into(), "secret".into());
    a.put(&item);
    let SyncReply::Group(first) = a
        .store
        .personal_sync(SyncCommand::Pairing(P::Initialize {
            endpoint: [1; 32],
            name: "Laptop".into(),
        }))
        .unwrap()
    else {
        panic!()
    };
    let before = a.prepare();
    let SyncReply::Invitation(invitation) = a
        .store
        .personal_sync(SyncCommand::Pairing(P::Invite))
        .unwrap()
    else {
        panic!()
    };
    let SyncReply::PairingRequest(request) = b
        .store
        .personal_sync(SyncCommand::Pairing(P::Join {
            invitation: invitation.clone(),
            group: first.clone(),
            endpoint: [2; 32],
            name: "Phone".into(),
        }))
        .unwrap()
    else {
        panic!()
    };
    a.store
        .personal_sync(SyncCommand::Pairing(P::Stage(request.clone())))
        .unwrap();
    a.restart();
    b.restart();
    let SyncReply::PairingStatus(status) =
        b.store.personal_sync(SyncCommand::PairingStatus).unwrap()
    else {
        panic!()
    };
    assert!(status.joining);
    assert_eq!(status.request.unwrap().id().unwrap(), request.id().unwrap());
    assert!(
        a.store
            .personal_sync(SyncCommand::Pairing(P::Approve([0; 32])))
            .is_err()
    );
    let SyncReply::Group(approved) = a
        .store
        .personal_sync(SyncCommand::Pairing(P::Approve(request.id().unwrap())))
        .unwrap()
    else {
        panic!()
    };
    assert_eq!(approved.membership().members().len(), 2);
    assert!(
        a.store
            .personal_sync(SyncCommand::Pairing(P::Stage(request.clone())))
            .is_err()
    );
    a.restart();
    let SyncReply::Group(retry) = a
        .store
        .personal_sync(SyncCommand::Pairing(P::Approve(request.id().unwrap())))
        .unwrap()
    else {
        panic!()
    };
    assert_eq!(retry.digest().unwrap(), approved.digest().unwrap());
    assert!(
        b.store
            .personal_sync(SyncCommand::Pairing(P::Accept(first.clone())))
            .is_err()
    );
    b.store
        .personal_sync(SyncCommand::Pairing(P::Accept(approved.clone())))
        .unwrap();
    b.restart();
    assert!(
        b.store
            .personal_sync(SyncCommand::Configure(first.membership().clone()))
            .is_err()
    );
    assert!(
        b.store
            .personal_sync(SyncCommand::Pairing(P::Accept(first)))
            .is_err()
    );
    let SyncReply::Invitation(member_invitation) = b
        .store
        .personal_sync(SyncCommand::Pairing(P::Invite))
        .unwrap()
    else {
        panic!()
    };
    assert_eq!(member_invitation.endpoint(), [2; 32]);
    assert_eq!(member_invitation.controller(), approved.controller());
    let after = a.prepare();
    assert_ne!(before, after);
    assert!(
        b.store
            .personal_sync(SyncCommand::Receive(after))
            .map(|reply| matches!(reply, SyncReply::Received(ReceiveOutcome::Applied)))
            .unwrap()
    );
    assert_eq!(b.read(&item.id).unwrap(), Some(item));
    let SyncReply::Group(pinned) = b.store.personal_sync(SyncCommand::Group).unwrap() else {
        panic!()
    };
    assert_eq!(pinned.digest().unwrap(), approved.digest().unwrap());
}

#[test]
fn pairing_requires_pending_capability_and_cancel_invalidates_it() {
    use super::pairing::PairingCommand as P;
    let a = Device::new();
    let b = Device::new();
    let c = Device::new();
    let SyncReply::Group(group) = a
        .store
        .personal_sync(SyncCommand::Pairing(P::Initialize {
            endpoint: [1; 32],
            name: "Laptop".into(),
        }))
        .unwrap()
    else {
        panic!()
    };
    assert!(
        b.store
            .personal_sync(SyncCommand::Pairing(P::Accept(group.clone())))
            .is_err()
    );
    let SyncReply::Invitation(invitation) = a
        .store
        .personal_sync(SyncCommand::Pairing(P::Invite))
        .unwrap()
    else {
        panic!()
    };
    let join = |device: &Device, endpoint| {
        let SyncReply::PairingRequest(request) = device
            .store
            .personal_sync(SyncCommand::Pairing(P::Join {
                invitation: invitation.clone(),
                group: group.clone(),
                endpoint,
                name: "Phone".into(),
            }))
            .unwrap()
        else {
            panic!()
        };
        request
    };
    let first = join(&b, [2; 32]);
    let second = join(&c, [3; 32]);
    a.store
        .personal_sync(SyncCommand::Pairing(P::Stage(first.clone())))
        .unwrap();
    assert!(
        a.store
            .personal_sync(SyncCommand::Pairing(P::Stage(second)))
            .is_err()
    );
    a.store
        .personal_sync(SyncCommand::Pairing(P::Cancel))
        .unwrap();
    assert!(
        a.store
            .personal_sync(SyncCommand::Pairing(P::Approve(first.id().unwrap())))
            .is_err()
    );
    assert!(
        a.store
            .personal_sync(SyncCommand::Pairing(P::Stage(first)))
            .is_err()
    );
    b.store
        .personal_sync(SyncCommand::Pairing(P::Cancel))
        .unwrap();
    assert!(
        b.store
            .personal_sync(SyncCommand::Pairing(P::Accept(group)))
            .is_err()
    );
}

#[test]
#[allow(clippy::too_many_lines)]
fn bilateral_merge_approval_survives_restart_and_cancel_preserves_groups() {
    use super::pairing::PairingCommand as P;
    let mut a = Device::new();
    let mut b = Device::new();
    let initialize = |device: &Device, endpoint| {
        let SyncReply::Group(group) = device
            .store
            .personal_sync(SyncCommand::Pairing(P::Initialize {
                endpoint,
                name: "Existing device".into(),
            }))
            .unwrap()
        else {
            panic!()
        };
        group
    };
    let ga = initialize(&a, [1; 32]);
    let gb = initialize(&b, [2; 32]);
    for cancel in [true, false] {
        let SyncReply::Invitation(invitation) = a
            .store
            .personal_sync(SyncCommand::Pairing(P::Invite))
            .unwrap()
        else {
            panic!()
        };
        let SyncReply::PairingRequest(request) = b
            .store
            .personal_sync(SyncCommand::Pairing(P::Join {
                invitation,
                group: ga.clone(),
                endpoint: [2; 32],
                name: "Existing device".into(),
            }))
            .unwrap()
        else {
            panic!()
        };
        let id = request.id().unwrap();
        let code = request.verification_code().unwrap();
        a.store
            .personal_sync(SyncCommand::Pairing(P::Stage(request)))
            .unwrap();
        assert!(
            a.store
                .personal_sync(SyncCommand::Pairing(P::Approve(id)))
                .is_err()
        );
        if cancel {
            for device in [&a, &b] {
                device
                    .store
                    .personal_sync(SyncCommand::Pairing(P::Cancel))
                    .unwrap();
            }
            a.restart();
            b.restart();
            for (device, old) in [(&a, &ga), (&b, &gb)] {
                let SyncReply::Group(group) =
                    device.store.personal_sync(SyncCommand::Group).unwrap()
                else {
                    panic!()
                };
                assert_eq!(group.digest().unwrap(), old.digest().unwrap());
            }
            continue;
        }
        assert!(
            b.store
                .personal_sync(SyncCommand::Pairing(P::ApproveJoin([0; 32])))
                .is_err()
        );
        b.store
            .personal_sync(SyncCommand::Pairing(P::ApproveJoin(id)))
            .unwrap();
        b.restart();
        let SyncReply::PairingStatus(status) =
            b.store.personal_sync(SyncCommand::PairingStatus).unwrap()
        else {
            panic!()
        };
        let approved_request = status.request.unwrap();
        assert_eq!(approved_request.id().unwrap(), id);
        assert_eq!(approved_request.verification_code().unwrap(), code);
        assert!(!approved_request.needs_merge_approval());
        a.store
            .personal_sync(SyncCommand::Pairing(P::Stage(approved_request)))
            .unwrap();
        a.restart();
        let SyncReply::Group(merged) = a
            .store
            .personal_sync(SyncCommand::Pairing(P::Approve(id)))
            .unwrap()
        else {
            panic!()
        };
        b.store
            .personal_sync(SyncCommand::Pairing(P::Accept(merged.clone())))
            .unwrap();
        b.restart();
        let SyncReply::Group(restored) = b.store.personal_sync(SyncCommand::Group).unwrap() else {
            panic!()
        };
        assert_eq!(restored.digest().unwrap(), merged.digest().unwrap());
        ga.accept_extension(&restored).unwrap();
        gb.accept_extension(&restored).unwrap();
    }
}

#[cfg(feature = "browser")]
mod passkeys;
