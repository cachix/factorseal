//! Bounded entry approval lifecycle.
//!
//! Pending approvals are held in memory and written through to the vault
//! store, so a request still waiting for review survives the vault sealing.
//! Resolved outcomes and the creation rate window stay in memory only.

use std::collections::VecDeque;
use std::time::{Duration, Instant};

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::vault::{
    DocumentKind, DocumentOperation, Provenance, SecretAddress, ServiceReason, VaultError,
    VaultResult, VaultStore,
};

use super::super::grant::{GrantTarget, promote_permission};
use super::super::{
    AccessRequester, CallerIdentity, GrantPermission, Permission, PermissionOperation,
    PermissionPrincipal, PermissionState, PermissionWaitStatus, SINGLE_USE_GRANT_SECONDS,
    VaultAction, VaultApplicationContext, VaultInteractionReference,
};
use super::access_log::{self, AccessTarget};
use crate::vault::signature::{permission_payload, verify};

/// The lifetime a person signed when approving: a duration (`None` for
/// until revoked), or a single use.
#[derive(Clone, Copy)]
pub(super) struct ApprovedLifetime {
    pub duration_seconds: Option<u64>,
    pub single_use: bool,
}

const APPROVAL_TTL_SECONDS: u64 = 7 * 24 * 60 * 60;
const MAX_PENDING_APPROVALS: usize = 128;
const MAX_PENDING_PER_CALLER: usize = 16;
const APPROVAL_RATE_WINDOW: Duration = Duration::from_mins(1);
const MAX_NEW_APPROVALS_PER_CALLER: usize = 8;
const MAX_NEW_APPROVALS: usize = 128;
const REQUESTER_GRACE: Duration = Duration::from_secs(2);

pub(super) const PERMISSION_CONTROL_NAMESPACE: &[u8] = b"factorseal/permissions/v1";

// Local-only like grants: `Authorization` documents are never listed,
// exported, archived, or replicated.
const PENDING_DOCUMENT_NAMESPACE: &[u8] = b"factorseal/pending-approvals/v1";
const PENDING_VERSION: u8 = 1;

pub(super) struct ApprovalCandidate {
    caller: CallerIdentity,
    application: VaultApplicationContext,
    scope: DocumentKind,
    namespace: Vec<u8>,
    address: Option<crate::SecretAddress>,
    permission: GrantPermission,
    operation: PermissionOperation,
    /// A write that carries an expiry; shown so prompts pick their default.
    expiring_write: bool,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ApprovalRecord {
    summary: Permission,
    caller: CallerIdentity,
    scope: DocumentKind,
    namespace: Vec<u8>,
    address: Option<crate::SecretAddress>,
    permission: GrantPermission,
    #[serde(skip)]
    awaited_until: Option<Instant>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct StoredApprovals {
    version: u8,
    records: Vec<ApprovalRecord>,
}

struct ResolvedRecord {
    id: String,
    caller_fingerprint: [u8; 32],
    status: PermissionWaitStatus,
    retain_until: u64,
}

#[derive(Default)]
pub(super) struct PendingApprovals {
    records: VecDeque<ApprovalRecord>,
    resolved: VecDeque<ResolvedRecord>,
    revision: u64,
    // Successful creations only, retained across denial/approval. The global
    // rate cap bounds this queue even if callers continually change identity.
    recent_creations: VecDeque<(Instant, [u8; 32])>,
    // `records` changed since they were last written to the store.
    unsaved: bool,
}

impl ApprovalCandidate {
    pub(super) fn for_keyring(
        caller: &CallerIdentity,
        service: &str,
        address: Option<crate::SecretAddress>,
        base_dir: String,
        operation: PermissionOperation,
    ) -> Self {
        let (project, profile) = crate::vault::secret_service_data::access_project(service);
        // Only SecretSpec lookups use a project root. An unrelated manifest
        // must never redirect an app's grant to a shared parent directory.
        let base_dir = if profile.is_some() {
            std::path::Path::new(&base_dir)
                .ancestors()
                .find(|folder| folder.join("secretspec.toml").is_file())
                .and_then(std::path::Path::to_str)
                .map(str::to_owned)
                .unwrap_or(base_dir)
        } else {
            base_dir
        };
        let permission = match operation {
            PermissionOperation::Get => GrantPermission::Get,
            PermissionOperation::Put => GrantPermission::Put,
            PermissionOperation::Delete => GrantPermission::Delete,
            PermissionOperation::Clear => GrantPermission::Clear,
        };
        Self {
            caller: caller.clone(),
            application: VaultApplicationContext {
                project: Some(project.clone()),
                profile,
                base_dir: Some(base_dir),
                reason: Some(format!("System keyring: {service}")),
                requested_permission_duration_seconds: None,
                declared_launch_chain: Vec::new(),
            },
            scope: DocumentKind::LinuxSecretService,
            namespace: project.into_bytes(),
            address,
            permission,
            operation,
            expiring_write: false,
        }
    }

    pub(super) fn require_keyring(&self, store: &VaultStore, now: u64) -> VaultResult<Option<u64>> {
        super::super::grant::require_grant_until(
            store,
            &self.caller,
            super::super::grant::GrantRequirement {
                scope: self.scope,
                namespace: Some(&self.namespace),
                address: self.address.as_ref(),
                project: self.application.project.as_deref(),
                base_dir: self.application.base_dir.as_deref(),
                permission: self.permission,
            },
            now,
        )
    }

    pub(super) fn for_request(
        caller: &CallerIdentity,
        application: Option<&VaultApplicationContext>,
        action: &VaultAction,
    ) -> Option<Self> {
        let application = application?.clone();
        let project = application.project.as_deref()?;
        let (scope, namespace, permission, operation) = match action {
            VaultAction::GetCache {
                project: requested,
                address,
            } if requested == project
                && address
                    .project()
                    .is_none_or(|address_project| address_project == project) =>
            {
                (
                    DocumentKind::SecretSpecProviderCache,
                    requested.as_bytes(),
                    GrantPermission::Get,
                    PermissionOperation::Get,
                )
            }
            VaultAction::PutCache {
                project: requested,
                address,
                ..
            } if requested == project
                && address
                    .project()
                    .is_none_or(|address_project| address_project == project) =>
            {
                (
                    DocumentKind::SecretSpecProviderCache,
                    requested.as_bytes(),
                    GrantPermission::Put,
                    PermissionOperation::Put,
                )
            }
            VaultAction::DeleteCache {
                project: requested,
                address,
            } if requested == project
                && address
                    .project()
                    .is_none_or(|address_project| address_project == project) =>
            {
                (
                    DocumentKind::SecretSpecProviderCache,
                    requested.as_bytes(),
                    GrantPermission::Delete,
                    PermissionOperation::Delete,
                )
            }
            // A namespace clear cannot be constrained to one project's
            // address prefix, so it and all non-CRUD actions are ineligible.
            _ => return None,
        };
        let address = match action {
            VaultAction::GetCache { address, .. }
            | VaultAction::PutCache { address, .. }
            | VaultAction::DeleteCache { address, .. } => {
                crate::SecretAddress::secret_spec(address.clone()).ok()?
            }
            _ => return None,
        };
        Some(Self {
            caller: caller.clone(),
            application,
            scope,
            namespace: namespace.to_vec(),
            address: Some(address),
            permission,
            operation,
            expiring_write: matches!(
                action,
                VaultAction::PutCache {
                    evict_at: Some(_),
                    ..
                }
            ),
        })
    }
}

fn pending_address() -> VaultResult<SecretAddress> {
    SecretAddress::new("pending", None)
}

impl PendingApprovals {
    pub(super) const fn revision(&self) -> u64 {
        self.revision
    }

    pub(super) fn changed(&mut self) {
        self.revision = self.revision.wrapping_add(1);
    }

    /// Restore the approvals that were still pending when the vault last
    /// sealed. Unreadable or unsupported data yields an empty set: dropping
    /// a waiting request only makes its caller ask again.
    pub(super) fn load(store: &VaultStore, now: u64) -> Self {
        let mut approvals = Self::default();
        let stored = pending_address()
            .and_then(|address| {
                store.get_at(
                    DocumentKind::Authorization,
                    PENDING_DOCUMENT_NAMESPACE,
                    &address,
                    now,
                )
            })
            .ok()
            .flatten()
            .and_then(|bytes| serde_json::from_slice::<StoredApprovals>(&bytes).ok())
            .filter(|stored| stored.version == PENDING_VERSION);
        let Some(stored) = stored else {
            return approvals;
        };
        let saved = stored.records.len();
        approvals.records = stored
            .records
            .into_iter()
            .filter(|record| {
                matches!(record.summary.state, PermissionState::Pending { .. })
                    && record.caller.validate().is_ok()
            })
            .take(MAX_PENDING_APPROVALS)
            .collect();
        approvals.unsaved = approvals.records.len() != saved;
        approvals.purge_expired(now);
        approvals
    }

    /// Write the pending approvals through to the store if they changed.
    pub(super) fn save(&mut self, store: &VaultStore, now: u64) -> VaultResult<()> {
        #[derive(Serialize)]
        struct Borrowed<'a> {
            version: u8,
            records: &'a VecDeque<ApprovalRecord>,
        }

        if !self.unsaved {
            return Ok(());
        }
        let address = pending_address()?;
        let operation = if self.records.is_empty() {
            DocumentOperation::Delete { address }
        } else {
            let value = Zeroizing::new(
                serde_json::to_vec(&Borrowed {
                    version: PENDING_VERSION,
                    records: &self.records,
                })
                .map_err(|error| VaultError::Protocol(error.to_string()))?,
            );
            // The store drops the document by itself once every request in
            // it has expired, even if the vault is never unsealed again.
            let evict_at = self
                .records
                .iter()
                .filter_map(|record| match record.summary.state {
                    PermissionState::Pending { expires_at, .. } => Some(expires_at),
                    PermissionState::Granted { .. } => None,
                })
                .max();
            DocumentOperation::Put {
                address,
                value,
                evict_at,
            }
        };
        store.mutate(
            DocumentKind::Authorization,
            PENDING_DOCUMENT_NAMESPACE,
            vec![operation],
            // Pending approvals are stored by the same authorization path as
            // the grants they may become.
            &Provenance::service(ServiceReason::GrantStorage),
            now,
        )?;
        self.unsaved = false;
        Ok(())
    }

    fn purge_expired(&mut self, now: u64) {
        let before = self.records.len();
        let mut expired = Vec::new();
        self.records.retain(|record| match record.summary.state {
            PermissionState::Pending { expires_at, .. } if expires_at <= now => {
                expired.push((
                    record.summary.id.clone(),
                    record.caller.fingerprint(),
                    expires_at,
                ));
                false
            }
            PermissionState::Pending { .. } => true,
            PermissionState::Granted { .. } => false,
        });
        for (id, caller_fingerprint, expires_at) in expired {
            self.push_resolved(
                id,
                caller_fingerprint,
                PermissionWaitStatus::Expired,
                expires_at.saturating_add(APPROVAL_TTL_SECONDS),
            );
        }
        self.resolved.retain(|record| record.retain_until > now);
        if self.records.len() != before {
            self.revision = self.revision.wrapping_add(1);
            self.unsaved = true;
        }
    }

    fn push_resolved(
        &mut self,
        id: String,
        caller_fingerprint: [u8; 32],
        status: PermissionWaitStatus,
        retain_until: u64,
    ) {
        if self.resolved.len() == MAX_PENDING_APPROVALS {
            self.resolved.pop_front();
        }
        self.resolved.push_back(ResolvedRecord {
            id,
            caller_fingerprint,
            status,
            retain_until,
        });
    }

    pub(super) fn create(
        &mut self,
        candidate: ApprovalCandidate,
        now: u64,
    ) -> VaultResult<VaultInteractionReference> {
        self.create_at(candidate, now, Instant::now())
    }

    #[allow(clippy::too_many_lines)]
    fn create_at(
        &mut self,
        candidate: ApprovalCandidate,
        now: u64,
        monotonic_now: Instant,
    ) -> VaultResult<VaultInteractionReference> {
        self.purge_expired(now);
        let expires_at = now
            .checked_add(APPROVAL_TTL_SECONDS)
            .ok_or(VaultError::Expired)?;
        // A legacy bridge may still use an existing broad grant, but cannot
        // create another broad approval without identifying the requested item.
        let address = candidate
            .address
            .as_ref()
            .ok_or(VaultError::AuthorizationRequired)?;
        if candidate.operation == PermissionOperation::Clear {
            return Err(VaultError::AuthorizationRequired);
        }
        let fingerprint = candidate.caller.fingerprint();
        if let Some(existing) = self.records.iter_mut().find(|record| {
            record.caller.fingerprint() == fingerprint
                && record.summary.application == candidate.application
                && record.address == candidate.address
                && record.namespace == candidate.namespace
                && record.scope == candidate.scope
                && record.permission == candidate.permission
                && matches!(
                    record.summary.state,
                    PermissionState::Pending { expiring_write, .. }
                        if expiring_write == candidate.expiring_write
                )
        }) {
            let PermissionState::Pending { expires_at, .. } = existing.summary.state else {
                unreachable!("queue stores only pending records");
            };
            existing.awaited_until = existing
                .awaited_until
                .max(Some(monotonic_now + REQUESTER_GRACE));
            return Ok(VaultInteractionReference {
                id: existing.summary.id.clone(),
                expires_at,
            });
        }
        self.recent_creations.retain(|(created, _)| {
            monotonic_now.saturating_duration_since(*created) < APPROVAL_RATE_WINDOW
        });
        if self.records.len() >= MAX_PENDING_APPROVALS
            || self
                .records
                .iter()
                .filter(|record| record.caller.fingerprint() == fingerprint)
                .count()
                >= MAX_PENDING_PER_CALLER
            || self.recent_creations.len() >= MAX_NEW_APPROVALS
            || self
                .recent_creations
                .iter()
                .filter(|(_, caller)| *caller == fingerprint)
                .count()
                >= MAX_NEW_APPROVALS_PER_CALLER
        {
            return Err(VaultError::ApprovalLimited);
        }
        let mut id_bytes = [0_u8; 16];
        let mut challenge = [0_u8; 32];
        getrandom::fill(&mut id_bytes)?;
        getrandom::fill(&mut challenge)?;
        let id = format!("prm_{}", URL_SAFE_NO_PAD.encode(id_bytes));
        let summary = Permission {
            target: Some(Box::new(
                GrantTarget::ProjectEntry {
                    address,
                    scope: candidate.scope,
                    namespace: &candidate.namespace,
                    project: candidate
                        .application
                        .project
                        .as_deref()
                        .expect("approval project"),
                    base_dir: candidate.application.base_dir.as_deref(),
                }
                .summary(),
            )),
            id: id.clone(),
            scope: Some(candidate.scope),
            operation: candidate.operation,
            principal: PermissionPrincipal::from(&candidate.caller),
            application: candidate.application,
            state: PermissionState::Pending {
                created_at: now,
                expires_at,
                challenge,
                awaited: false,
                expiring_write: candidate.expiring_write,
            },
        };
        self.records.push_back(ApprovalRecord {
            summary,
            caller: candidate.caller,
            scope: candidate.scope,
            namespace: candidate.namespace,
            address: candidate.address,
            permission: candidate.permission,
            awaited_until: Some(monotonic_now + REQUESTER_GRACE),
        });
        self.recent_creations
            .push_back((monotonic_now, fingerprint));
        crate::security::events::record(crate::security::events::Kind::ApprovalCreated);
        self.revision = self.revision.wrapping_add(1);
        self.unsaved = true;
        Ok(VaultInteractionReference { id, expires_at })
    }

    pub(super) fn list(&mut self, now: u64) -> (u64, Vec<Permission>) {
        self.list_at(now, Instant::now())
    }

    fn list_at(&mut self, now: u64, monotonic_now: Instant) -> (u64, Vec<Permission>) {
        self.purge_expired(now);
        (
            self.revision,
            self.records
                .iter()
                .map(|record| {
                    let mut summary = record.summary.clone();
                    if let PermissionState::Pending { awaited, .. } = &mut summary.state {
                        *awaited = record
                            .awaited_until
                            .is_some_and(|until| until > monotonic_now);
                    }
                    summary
                })
                .collect(),
        )
    }

    pub(super) fn awaited(&mut self, caller: &CallerIdentity, id: &str, until: Instant) {
        let fingerprint = caller.fingerprint();
        if let Some(record) = self
            .records
            .iter_mut()
            .find(|record| record.summary.id == id && record.caller.fingerprint() == fingerprint)
        {
            record.awaited_until = record.awaited_until.max(Some(until + REQUESTER_GRACE));
        }
    }

    /// Returns who was refused and what they asked to read, for the access log.
    pub(super) fn deny(
        &mut self,
        id: &str,
        now: u64,
    ) -> VaultResult<Option<(AccessRequester, AccessTarget)>> {
        self.purge_expired(now);
        let index = self
            .records
            .iter()
            .position(|record| record.summary.id == id)
            .ok_or_else(|| VaultError::Protocol("permission is missing or expired".to_owned()))?;
        let record = self.records.remove(index).expect("located above");
        self.unsaved = true;
        crate::security::events::record(crate::security::events::Kind::ApprovalDenied);
        let expires_at = match record.summary.state {
            PermissionState::Pending { expires_at, .. } => expires_at,
            PermissionState::Granted { .. } => unreachable!("queue stores only pending records"),
        };
        self.push_resolved(
            id.to_owned(),
            record.caller.fingerprint(),
            PermissionWaitStatus::Denied,
            expires_at.saturating_add(APPROVAL_TTL_SECONDS),
        );
        self.revision = self.revision.wrapping_add(1);
        Ok((record.permission == GrantPermission::Get).then(|| {
            (
                access_log::program(record.summary.principal, Some(&record.summary.application)),
                AccessTarget {
                    scope: record.scope,
                    namespace: if record.scope == DocumentKind::LinuxSecretService {
                        crate::vault::secret_service_data::NAMESPACE.to_vec()
                    } else {
                        record.namespace
                    },
                    address: record.address,
                },
            )
        }))
    }

    pub(super) fn status(
        &mut self,
        caller: &CallerIdentity,
        id: &str,
        now: u64,
    ) -> Option<PermissionWaitStatus> {
        self.purge_expired(now);
        let fingerprint = caller.fingerprint();
        if self
            .records
            .iter()
            .any(|record| record.summary.id == id && record.caller.fingerprint() == fingerprint)
        {
            return Some(PermissionWaitStatus::Pending);
        }
        self.resolved
            .iter()
            .find(|record| record.id == id && record.caller_fingerprint == fingerprint)
            .map(|record| record.status)
    }

    pub(super) fn approve(
        &mut self,
        store: &VaultStore,
        id: &str,
        signature: &[u8],
        lifetime: ApprovedLifetime,
        now: u64,
        provenance: &Provenance,
    ) -> VaultResult<()> {
        let ApprovedLifetime {
            duration_seconds: grant_duration_seconds,
            single_use,
        } = lifetime;
        self.purge_expired(now);
        let index = self
            .records
            .iter()
            .position(|record| record.summary.id == id)
            .ok_or_else(|| VaultError::Protocol("permission is missing or expired".to_owned()))?;
        let record = &self.records[index];
        let PermissionState::Pending { challenge, .. } = record.summary.state else {
            return Err(VaultError::Protocol("permission is not pending".to_owned()));
        };
        verify(
            store.device().public_signing_key(),
            &permission_payload(
                &record.summary.id,
                &challenge,
                grant_duration_seconds,
                single_use,
            ),
            signature,
        )?;
        // Only a SecretSpec write consumes a single-use grant (see
        // `grant::require_grant_consuming`); any other request would keep it
        // until it expires, so refuse to create one.
        if single_use
            && (record.scope != DocumentKind::SecretSpecProviderCache
                || record.permission != GrantPermission::Put)
        {
            return Err(VaultError::Protocol(
                "only a SecretSpec write can be approved for one write".to_owned(),
            ));
        }
        let grant_duration_seconds = if single_use {
            Some(SINGLE_USE_GRANT_SECONDS)
        } else {
            grant_duration_seconds
        };
        let grant_expires_at = grant_duration_seconds
            .map(|duration| now.checked_add(duration).ok_or(VaultError::Expired))
            .transpose()?;
        let project = record
            .summary
            .application
            .project
            .as_deref()
            .ok_or_else(|| VaultError::Protocol("permission has no project".to_owned()))?;
        let mut permission = record.summary.clone();
        permission.state = PermissionState::Granted {
            granted_at: now,
            expires_at: grant_expires_at,
            single_use,
        };
        promote_permission(
            store,
            &record.caller,
            GrantTarget::ProjectEntry {
                address: record
                    .address
                    .as_ref()
                    .ok_or(VaultError::AuthorizationRequired)?,
                scope: record.scope,
                namespace: &record.namespace,
                project,
                base_dir: record.summary.application.base_dir.as_deref(),
            },
            record.permission,
            permission,
            now,
            provenance,
        )?;
        let caller_fingerprint = record.caller.fingerprint();
        self.records.remove(index);
        self.unsaved = true;
        crate::security::events::record(crate::security::events::Kind::ApprovalGranted);
        self.push_resolved(
            id.to_owned(),
            caller_fingerprint,
            PermissionWaitStatus::Granted,
            now.saturating_add(APPROVAL_TTL_SECONDS),
        );
        self.revision = self.revision.wrapping_add(1);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vault::CallerPlatform;

    fn candidate(caller: u8, project: usize) -> ApprovalCandidate {
        let project = format!("project-{project}");
        ApprovalCandidate {
            caller: CallerIdentity::new(
                CallerPlatform::Linux,
                "uid:1000",
                format!("app-{caller}"),
                [caller; 32],
                None,
            )
            .unwrap(),
            application: VaultApplicationContext::new(Some(project.clone()), None, None, None)
                .unwrap(),
            scope: DocumentKind::SecretSpecProviderCache,
            namespace: project.into_bytes(),
            address: Some(crate::SecretAddress::new("test-entry", None).unwrap()),
            permission: GrantPermission::Get,
            operation: PermissionOperation::Get,
            expiring_write: false,
        }
    }

    #[test]
    fn pending_approvals_do_not_coalesce_different_entries() {
        let mut approvals = PendingApprovals::default();
        let first = approvals.create(candidate(0, 0), 100).unwrap();
        let mut other = candidate(0, 0);
        other.address = Some(crate::SecretAddress::new("other-entry", None).unwrap());
        let second = approvals.create(other, 100).unwrap();
        assert_ne!(first.id, second.id);
        let mut missing = candidate(0, 0);
        missing.address = None;
        assert!(matches!(
            approvals.create(missing, 100),
            Err(VaultError::AuthorizationRequired)
        ));
    }

    #[test]
    fn only_secretspec_lookups_share_a_project_folder() {
        let directory = tempfile::tempdir().unwrap();
        let root = directory.path();
        let first = root.join("first");
        let second = root.join("second");
        std::fs::create_dir(&first).unwrap();
        std::fs::create_dir(&second).unwrap();
        let lookup = |service, cwd: &std::path::Path| {
            let request = ApprovalCandidate::for_keyring(
                &candidate(0, 0).caller,
                service,
                Some(crate::SecretAddress::new("item-1", None).unwrap()),
                cwd.to_str().unwrap().to_owned(),
                PermissionOperation::Get,
            );
            std::path::PathBuf::from(request.application.base_dir.unwrap())
        };
        let project = "service/secretspec/demo/default/TOKEN";
        assert_eq!(lookup(project, &first), first);
        std::fs::write(root.join("secretspec.toml"), "").unwrap();
        for ordinary in ["service/example", "attributes/lookup"] {
            assert_eq!(lookup(ordinary, &first), first);
            assert_eq!(lookup(ordinary, &second), second);
        }
        assert_eq!(lookup(project, &first), root);
        assert_eq!(lookup(project, &second), root);
        std::fs::write(first.join("secretspec.toml"), "").unwrap();
        assert_eq!(lookup(project, &first), first);
    }

    #[test]
    fn denied_keyring_reads_name_the_stored_item() {
        let mut approvals = PendingApprovals::default();
        let item = crate::SecretAddress::new("item-1", None).unwrap();
        let keyring = ApprovalCandidate::for_keyring(
            &candidate(0, 0).caller,
            "service/github",
            Some(item.clone()),
            "/home".to_owned(),
            PermissionOperation::Get,
        );
        let id = approvals.create(keyring, 100).unwrap().id;
        let (_, target) = approvals.deny(&id, 101).unwrap().unwrap();
        assert_eq!(
            target,
            AccessTarget {
                scope: DocumentKind::LinuxSecretService,
                namespace: crate::vault::secret_service_data::NAMESPACE.to_vec(),
                address: Some(item),
            }
        );

        let mut write = candidate(0, 0);
        write.permission = GrantPermission::Put;
        let id = approvals.create(write, 102).unwrap().id;
        assert_eq!(approvals.deny(&id, 103).unwrap(), None);
    }

    #[test]
    fn duplicate_approvals_do_not_refresh_expiry_or_revision_even_at_capacity() {
        let mut approvals = PendingApprovals::default();
        let instant = Instant::now();
        let original = approvals.create_at(candidate(0, 0), 100, instant).unwrap();
        for project in 1..MAX_NEW_APPROVALS_PER_CALLER {
            approvals
                .create_at(candidate(0, project), 100, instant)
                .unwrap();
        }
        let revision = approvals.revision();
        let repeated = approvals.create_at(candidate(0, 0), 200, instant).unwrap();
        assert_eq!(original.id, repeated.id);
        assert_eq!(original.expires_at, repeated.expires_at);
        assert_eq!(revision, approvals.revision());
        assert!(matches!(
            approvals.create_at(candidate(0, 99), 200, instant),
            Err(VaultError::ApprovalLimited)
        ));
    }

    #[test]
    fn approvals_count_as_awaited_only_while_their_requester_waits() {
        let awaited = |approvals: &mut PendingApprovals, at| {
            approvals
                .list_at(100, at)
                .1
                .iter()
                .map(|permission| {
                    matches!(
                        permission.state,
                        PermissionState::Pending { awaited: true, .. }
                    )
                })
                .collect::<Vec<_>>()
        };
        let mut approvals = PendingApprovals::default();
        let start = Instant::now();
        let first = approvals.create_at(candidate(0, 0), 100, start).unwrap();
        assert_eq!(awaited(&mut approvals, start), [true]);
        assert_eq!(awaited(&mut approvals, start + REQUESTER_GRACE), [false]);
        let caller = candidate(0, 0).caller;
        let deadline = start + Duration::from_secs(5);
        approvals.awaited(&caller, &first.id, deadline);
        assert_eq!(awaited(&mut approvals, deadline), [true]);
        assert_eq!(awaited(&mut approvals, deadline + REQUESTER_GRACE), [false]);
        approvals.awaited(
            &candidate(1, 0).caller,
            &first.id,
            deadline + REQUESTER_GRACE,
        );
        assert_eq!(awaited(&mut approvals, deadline + REQUESTER_GRACE), [false]);
        let later = deadline + Duration::from_mins(1);
        let retried = approvals.create_at(candidate(0, 0), 160, later).unwrap();
        assert_eq!(retried.id, first.id);
        assert_eq!(awaited(&mut approvals, later), [true]);
        let PermissionState::Pending { awaited, .. } = approvals.records[0].summary.state else {
            panic!("pending");
        };
        assert!(!awaited);
    }

    #[test]
    fn approval_rate_survives_denial_and_wall_clock_changes() {
        let mut approvals = PendingApprovals::default();
        let instant = Instant::now();
        for project in 0..MAX_NEW_APPROVALS_PER_CALLER {
            let request = approvals
                .create_at(candidate(0, project), 100, instant)
                .unwrap();
            approvals.deny(&request.id, 100).unwrap();
        }
        for wall in [0, 100, 1_000_000] {
            assert!(matches!(
                approvals.create_at(candidate(0, 99), wall, instant),
                Err(VaultError::ApprovalLimited)
            ));
        }
        // Another caller still has a budget; advancing only the monotonic
        // clock replenishes the original caller's creation budget.
        approvals.create_at(candidate(1, 99), 100, instant).unwrap();
        approvals
            .create_at(candidate(0, 99), 100, instant + APPROVAL_RATE_WINDOW)
            .unwrap();
    }

    #[test]
    fn pending_quota_preserves_other_callers_and_existing_requests() {
        let mut approvals = PendingApprovals::default();
        let instant = Instant::now();
        for project in 0..MAX_PENDING_PER_CALLER {
            let batch = u32::try_from(project / MAX_NEW_APPROVALS_PER_CALLER).unwrap();
            approvals
                .create_at(
                    candidate(0, project),
                    100,
                    instant + APPROVAL_RATE_WINDOW * batch,
                )
                .unwrap();
        }
        let later = instant + APPROVAL_RATE_WINDOW * 3;
        let original_ids: Vec<_> = approvals
            .records
            .iter()
            .map(|record| record.summary.id.clone())
            .collect();
        assert!(matches!(
            approvals.create_at(candidate(0, 99), 100, later),
            Err(VaultError::ApprovalLimited)
        ));
        approvals.create_at(candidate(1, 99), 100, later).unwrap();
        for id in original_ids {
            assert_eq!(
                approvals.status(&candidate(0, 0).caller, &id, 100),
                Some(PermissionWaitStatus::Pending)
            );
        }
    }

    #[test]
    fn global_capacity_rejects_new_requests_without_evicting_pending_approvals() {
        let mut approvals = PendingApprovals::default();
        let instant = Instant::now();
        for index in 0..MAX_PENDING_APPROVALS {
            let caller = u8::try_from(index / MAX_NEW_APPROVALS_PER_CALLER).unwrap();
            approvals
                .create_at(candidate(caller, index), 100, instant)
                .unwrap();
        }
        let before: Vec<_> = approvals
            .records
            .iter()
            .map(|record| record.summary.id.clone())
            .collect();
        let revision = approvals.revision();
        assert!(matches!(
            approvals.create_at(candidate(99, 99), 100, instant + APPROVAL_RATE_WINDOW),
            Err(VaultError::ApprovalLimited)
        ));
        assert_eq!(
            before,
            approvals
                .records
                .iter()
                .map(|record| record.summary.id.clone())
                .collect::<Vec<_>>()
        );
        assert_eq!(revision, approvals.revision());
        // Expiration frees capacity.
        approvals
            .create_at(
                candidate(99, 99),
                100 + APPROVAL_TTL_SECONDS,
                instant + APPROVAL_RATE_WINDOW,
            )
            .unwrap();
    }

    #[test]
    fn global_rate_is_bounded_even_when_callers_rotate_and_requests_are_resolved() {
        let mut approvals = PendingApprovals::default();
        let instant = Instant::now();
        for index in 0..MAX_NEW_APPROVALS {
            let caller = u8::try_from(index / MAX_NEW_APPROVALS_PER_CALLER).unwrap();
            let request = approvals
                .create_at(candidate(caller, index), 100, instant)
                .unwrap();
            approvals.deny(&request.id, 100).unwrap();
        }
        assert!(matches!(
            approvals.create_at(candidate(99, 99), 100, instant),
            Err(VaultError::ApprovalLimited)
        ));
        approvals
            .create_at(candidate(99, 99), 100, instant + APPROVAL_RATE_WINDOW)
            .unwrap();
    }
}
