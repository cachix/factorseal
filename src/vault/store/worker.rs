use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use hmac::{Hmac, Mac};
use sha2::Sha256;
use turso::Connection;
#[cfg(all(test, feature = "hardware"))]
use turso::params;
use zeroize::Zeroizing;

#[cfg(all(test, feature = "hardware"))]
use crate::vault::{DATABASE_FILE, VaultStore};
use crate::vault::{
    DocumentId, DocumentKind, DocumentOperation, EncryptedSnapshot, HistoryEntry,
    InstallationSecrets, MutationContext, Provenance, SecretAddress, SecretDocument, SecretRead,
    SecretSpecAddress, ServiceReason, UnsealedVault, VaultEntryMetadata, VaultError, VaultMetadata,
    VaultResult,
};

use super::bootstrap::open_store;
use super::chain::ProtectedCommit;
#[cfg(all(test, feature = "hardware"))]
use super::database::query_count;
#[cfg(all(test, feature = "hardware"))]
use super::database::row_blob;
use super::{HistoryPage, StorePage};

mod integrity;
mod mutation;
#[cfg(feature = "browser")]
mod passkey;
mod state;
#[cfg(feature = "personal-sync")]
mod sync;
#[cfg(feature = "personal-sync")]
pub(crate) use sync::{PairingCommand, SyncCommand, SyncReply};

const COMMAND_QUEUE: usize = 64;
const MAX_COMMIT_CHAIN: usize = 1_000_000;
/// Provenance recorded when the store removes a record on its own because
/// its eviction deadline passed.
const EXPIRY: Provenance = Provenance::service(ServiceReason::Expiry);

/// One value per requested address, absent when missing or expired.
pub(super) type SecretValues = Vec<Option<crate::security::LockedBytes>>;

pub(crate) struct StoredSecret {
    pub(crate) value: crate::security::LockedBytes,
    pub(crate) expires_at: Option<u64>,
}

pub(super) struct WorkerControl {
    pub(super) sender: mpsc::SyncSender<Command>,
    join: Mutex<Option<JoinHandle<()>>>,
    status: Arc<WorkerStatus>,
}

#[derive(Default)]
struct WorkerStatus {
    sealed: Arc<AtomicBool>,
    shutdown_complete: AtomicBool,
    deadline: Mutex<Option<Instant>>,
    emergency_exit: AtomicBool,
}

impl WorkerStatus {
    fn is_sealed(&self) -> bool {
        let expired = self.deadline.lock().map_or(true, |deadline| {
            deadline.is_some_and(|deadline| Instant::now() >= deadline)
        });
        if expired {
            self.sealed.store(true, Ordering::Release);
        }
        self.sealed.load(Ordering::Acquire)
    }
}

struct WorkerExit(Arc<WorkerStatus>);
impl Drop for WorkerExit {
    fn drop(&mut self) {
        self.0.sealed.store(true, Ordering::Release);
        self.0.shutdown_complete.store(true, Ordering::Release);
    }
}

impl WorkerControl {
    pub(super) fn seal_signal(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.status.sealed)
    }

    pub(super) fn start(root: PathBuf, unsealed: UnsealedVault) -> VaultResult<Self> {
        let total = Instant::now();
        let (sender, receiver) = mpsc::sync_channel(COMMAND_QUEUE);
        let (ready_sender, ready_receiver) = mpsc::sync_channel(1);
        let status = Arc::new(WorkerStatus::default());
        let worker_status = Arc::clone(&status);
        let spawn_started = Instant::now();
        let join = thread::Builder::new()
            .name("factorseal-store".to_owned())
            .spawn(move || run_worker(root, unsealed, receiver, ready_sender, worker_status))
            .map_err(|error| VaultError::Database(error.to_string()))?;
        crate::timing::record("store_worker", "spawn_thread", spawn_started, "ok");

        let ready_started = Instant::now();
        let ready_result = ready_receiver.recv();
        crate::timing::record(
            "store_worker",
            "wait_until_ready",
            ready_started,
            if matches!(&ready_result, Ok(Ok(()))) {
                "ok"
            } else {
                "error"
            },
        );
        crate::timing::record(
            "store_worker",
            "total",
            total,
            if matches!(&ready_result, Ok(Ok(()))) {
                "ok"
            } else {
                "error"
            },
        );
        match ready_result {
            Ok(Ok(())) => {
                let watched = Arc::downgrade(&status);
                let control = Self {
                    sender,
                    join: Mutex::new(Some(join)),
                    status,
                };
                // Independent of the state mutex and the database thread.
                thread::Builder::new()
                    .name("factorseal-lease-watchdog".to_owned())
                    .spawn(move || watch_shutdown(&watched))
                    .map_err(|error| VaultError::Database(error.to_string()))?;
                Ok(control)
            }
            Ok(Err(error)) => {
                let _ = join.join();
                Err(error)
            }
            Err(_) => {
                let _ = join.join();
                Err(VaultError::WorkerUnavailable)
            }
        }
    }

    pub(super) fn shutdown(&self) {
        self.request_shutdown();
        let Ok(mut join) = self.join.lock() else {
            return;
        };
        if let Some(handle) = join.take() {
            let _ = handle.join();
        }
        // Concurrent callers must not observe sealing as complete until the
        // caller that took the join handle has finished waiting for it. The
        // join mutex provides that hand-off even when this caller did not
        // initiate shutdown.
        self.status.shutdown_complete.store(true, Ordering::Release);
    }

    pub(super) fn request_shutdown(&self) {
        self.status.sealed.store(true, Ordering::Release);
        // A full queue must not prevent announcing shutdown. The worker also
        // polls the out-of-band flag and drops queued secret-bearing commands.
        let _ = self.sender.try_send(Command::Shutdown);
    }

    pub(super) fn set_deadline(&self, deadline: Instant) -> VaultResult<()> {
        let mut current = self
            .status
            .deadline
            .lock()
            .map_err(|_| VaultError::WorkerUnavailable)?;
        if self.status.sealed.load(Ordering::Acquire)
            || current.is_some_and(|old| Instant::now() >= old)
        {
            self.status.sealed.store(true, Ordering::Release);
            return Err(VaultError::Sealed);
        }
        *current = Some(deadline);
        Ok(())
    }

    pub(super) fn deadline(&self) -> VaultResult<Option<Instant>> {
        self.status
            .deadline
            .lock()
            .map(|deadline| *deadline)
            .map_err(|_| VaultError::WorkerUnavailable)
    }

    #[cfg(feature = "vault")]
    pub(super) fn enable_emergency_exit(&self) {
        self.status.emergency_exit.store(true, Ordering::Release);
    }

    pub(super) fn is_sealed(&self) -> bool {
        self.status.is_sealed()
    }

    #[cfg(any(feature = "vault", all(test, feature = "hardware")))]
    pub(super) fn is_shutdown_complete(&self) -> bool {
        self.status.shutdown_complete.load(Ordering::Acquire)
    }
}

impl Drop for WorkerControl {
    fn drop(&mut self) {
        self.shutdown();
    }
}

fn watch_shutdown(watched: &std::sync::Weak<WorkerStatus>) {
    let mut sealing_at = None;
    while let Some(status) = watched.upgrade() {
        if status.shutdown_complete.load(Ordering::Acquire) {
            break;
        }
        if status.is_sealed() {
            let started = *sealing_at.get_or_insert_with(Instant::now);
            if status.emergency_exit.load(Ordering::Acquire)
                && started.elapsed() >= Duration::from_secs(1)
            {
                // A wedged native key owner exits without creating a core dump.
                std::process::exit(1);
            }
        }
        drop(status);
        thread::sleep(Duration::from_millis(20));
    }
}

pub(super) enum Command {
    #[cfg(all(
        feature = "personal-sync",
        any(target_os = "linux", target_os = "macos")
    ))]
    SignSudoRequest {
        payload: Vec<u8>,
        response: mpsc::Sender<VaultResult<Vec<u8>>>,
    },
    #[cfg(feature = "browser")]
    RegisterPasskey {
        request: crate::vault::passkey::VerifiedRequest,
        algorithm: crate::vault::passkey::Algorithm,
        user: crate::vault::passkey::RegistrationUser,
        provenance: Provenance,
        now: u64,
        response: mpsc::Sender<VaultResult<Option<crate::vault::passkey::Registration>>>,
    },
    #[cfg(feature = "browser")]
    PasskeyAccounts {
        rp_id: String,
        allow: Option<Vec<[u8; 32]>>,
        response: mpsc::Sender<VaultResult<Vec<crate::browser::passkey::PasskeyAccount>>>,
    },
    #[cfg(feature = "browser")]
    AssertPasskey {
        request: crate::vault::passkey::VerifiedRequest,
        credential_id: [u8; 32],
        response: mpsc::Sender<VaultResult<crate::vault::passkey::Assertion>>,
    },
    #[cfg(feature = "browser")]
    ExportPasskeyBackup {
        key: crate::vault::WireSecret,
        cursor: Option<String>,
        response: mpsc::Sender<VaultResult<super::StorePage<crate::vault::PasskeyBackupEntry>>>,
    },
    #[cfg(feature = "browser")]
    RestorePasskeyBackup {
        key: crate::vault::WireSecret,
        entry: crate::vault::PasskeyBackupEntry,
        validate_only: bool,
        provenance: Provenance,
        now: u64,
        response: mpsc::Sender<VaultResult<crate::vault::VaultEntryImportStatus>>,
    },
    #[cfg(feature = "personal-sync")]
    PersonalSync {
        action: SyncCommand,
        response: mpsc::Sender<VaultResult<SyncReply>>,
    },
    ExportRevision {
        response: mpsc::Sender<VaultResult<Option<[u8; 32]>>>,
    },
    Get {
        scope: DocumentKind,
        partition: Vec<u8>,
        address: SecretAddress,
        now: u64,
        response: mpsc::Sender<VaultResult<Option<StoredSecret>>>,
    },
    GetMany {
        scope: DocumentKind,
        partition: Vec<u8>,
        addresses: Vec<SecretAddress>,
        now: u64,
        response: mpsc::Sender<VaultResult<SecretValues>>,
    },
    Put {
        scope: DocumentKind,
        partition: Vec<u8>,
        address: SecretAddress,
        value: Zeroizing<Vec<u8>>,
        evict_at: Option<u64>,
        provenance: Provenance,
        now: u64,
        response: mpsc::Sender<VaultResult<()>>,
    },
    Mutate {
        scope: DocumentKind,
        partition: Vec<u8>,
        operations: Vec<DocumentOperation>,
        provenance: Provenance,
        now: u64,
        response: mpsc::Sender<VaultResult<()>>,
    },
    Delete {
        scope: DocumentKind,
        partition: Vec<u8>,
        address: SecretAddress,
        provenance: Provenance,
        now: u64,
        response: mpsc::Sender<VaultResult<bool>>,
    },
    PurgeExpired {
        now: u64,
        response: mpsc::Sender<VaultResult<usize>>,
    },
    Clear {
        scope: DocumentKind,
        partition: Vec<u8>,
        provenance: Provenance,
        now: u64,
        response: mpsc::Sender<VaultResult<usize>>,
    },
    ListHistory {
        scope: DocumentKind,
        partition: Vec<u8>,
        address: Option<SecretAddress>,
        before_seq: Option<u64>,
        limit: u16,
        response: mpsc::Sender<VaultResult<HistoryPage>>,
    },
    ListProjects {
        cursor: Option<String>,
        limit: u16,
        now: u64,
        response: mpsc::Sender<VaultResult<StorePage<String>>>,
    },
    ListProjectAddresses {
        project: String,
        cursor: Option<String>,
        limit: u16,
        now: u64,
        response: mpsc::Sender<VaultResult<StorePage<SecretSpecAddress>>>,
    },
    ListVaultEntries {
        cursor: Option<String>,
        limit: u16,
        now: u64,
        response: mpsc::Sender<VaultResult<StorePage<VaultEntryMetadata>>>,
    },
    Shutdown,
}

pub(super) fn request<T>(
    sender: &mpsc::SyncSender<Command>,
    command: impl FnOnce(mpsc::Sender<VaultResult<T>>) -> Command,
) -> VaultResult<T> {
    let (response_sender, response_receiver) = mpsc::channel();
    sender
        .send(command(response_sender))
        .map_err(|_| VaultError::WorkerUnavailable)?;
    response_receiver
        .recv()
        .map_err(|_| VaultError::WorkerUnavailable)?
}

#[allow(clippy::needless_pass_by_value)]
fn run_worker(
    root: PathBuf,
    unsealed: UnsealedVault,
    receiver: mpsc::Receiver<Command>,
    ready: mpsc::SyncSender<VaultResult<()>>,
    status: Arc<WorkerStatus>,
) {
    // Declared before the key owner, so completion is published after keys
    // are dropped, including unwinding and startup failures.
    let _exited = WorkerExit(Arc::clone(&status));
    // Move argument-owned secrets and queued commands into locals declared
    // after the completion guard, so they are destroyed before it on every exit.
    let unsealed = unsealed;
    let receiver = receiver;
    let runtime_started = Instant::now();
    let runtime = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(error) => {
            let _ = ready.send(Err(VaultError::Database(error.to_string())));
            return;
        }
    };
    crate::timing::record("store_worker", "build_async_runtime", runtime_started, "ok");
    let open_started = Instant::now();
    let opened = runtime.block_on(StoreWorker::open(&root, unsealed));
    crate::timing::record(
        "store_worker",
        "open_encrypted_store",
        open_started,
        if opened.is_ok() { "ok" } else { "error" },
    );
    let mut worker = match opened {
        Ok(worker) => worker,
        Err(error) => {
            let _ = ready.send(Err(error));
            return;
        }
    };
    if ready.send(Ok(())).is_err() {
        return;
    }
    while !status.is_sealed() {
        match receiver.recv_timeout(Duration::from_millis(20)) {
            Ok(command) if !status.is_sealed() => {
                if !execute_command(&runtime, &mut worker, command, &status) {
                    break;
                }
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {}
            _ => break,
        }
    }
}

#[expect(
    clippy::needless_pass_by_value,
    reason = "completion consumes the one-shot response sender"
)]
fn send_result<T>(
    response: mpsc::Sender<VaultResult<T>>,
    result: VaultResult<T>,
    status: &WorkerStatus,
) {
    let fatal = matches!(
        &result,
        Err(VaultError::Signature
            | VaultError::Crypto
            | VaultError::InvalidData(_)
            | VaultError::Database(_)
            | VaultError::Automerge(_))
    );
    let result = if status.is_sealed() {
        Err(VaultError::Sealed)
    } else {
        result
    };
    if fatal {
        crate::security::events::record(crate::security::events::Kind::IntegrityFailure);
        status.sealed.store(true, Ordering::Release);
    }
    let _ = response.send(result);
}

// One flat dispatch per command keeps every worker entry point visible here.
#[allow(clippy::too_many_lines)]
fn execute_command(
    runtime: &tokio::runtime::Runtime,
    worker: &mut StoreWorker,
    command: Command,
    status: &WorkerStatus,
) -> bool {
    match command {
        #[cfg(all(
            feature = "personal-sync",
            any(target_os = "linux", target_os = "macos")
        ))]
        Command::SignSudoRequest { payload, response } => {
            use crate::vault::signature::SigningProvider as _;
            let result = worker
                .secrets
                .signer(
                    worker.device.installation_id(),
                    worker.device.device_vault_id(),
                )
                .and_then(|signer| signer.sign(&payload));
            send_result(response, result, status);
        }
        #[cfg(feature = "browser")]
        Command::RegisterPasskey {
            request,
            algorithm,
            user,
            provenance,
            now,
            response,
        } => {
            let result = runtime.block_on(worker.register_passkey(
                &request,
                algorithm,
                &user,
                &provenance,
                now,
            ));
            send_result(response, result, status);
        }
        #[cfg(feature = "browser")]
        Command::PasskeyAccounts {
            rp_id,
            allow,
            response,
        } => {
            let result = runtime.block_on(worker.passkey_accounts(&rp_id, allow.as_deref()));
            send_result(response, result, status);
        }
        #[cfg(feature = "browser")]
        Command::AssertPasskey {
            request,
            credential_id,
            response,
        } => {
            let result = runtime.block_on(worker.assert_passkey(&request, credential_id));
            send_result(response, result, status);
        }
        #[cfg(feature = "browser")]
        Command::ExportPasskeyBackup {
            key,
            cursor,
            response,
        } => {
            let result = runtime.block_on(worker.export_passkey_backup(&key, cursor.as_deref()));
            send_result(response, result, status);
        }
        #[cfg(feature = "browser")]
        Command::RestorePasskeyBackup {
            key,
            entry,
            validate_only,
            provenance,
            now,
            response,
        } => {
            let result = runtime.block_on(worker.restore_passkey_backup(
                &key,
                &entry,
                validate_only,
                &provenance,
                now,
            ));
            send_result(response, result, status);
        }
        #[cfg(feature = "personal-sync")]
        Command::PersonalSync { action, response } => {
            let result = runtime.block_on(worker.personal_sync(action));
            send_result(response, result, status);
        }
        Command::Get {
            scope,
            partition,
            address,
            now,
            response,
        } => {
            let document_id = worker.document_id(scope, &partition);
            let result =
                runtime.block_on(worker.get(document_id, scope, &partition, &address, now));
            send_result(response, result, status);
        }
        Command::GetMany {
            scope,
            partition,
            addresses,
            now,
            response,
        } => {
            let document_id = worker.document_id(scope, &partition);
            let result =
                runtime.block_on(worker.get_many(document_id, scope, &partition, &addresses, now));
            send_result(response, result, status);
        }
        Command::Put {
            scope,
            partition,
            address,
            value,
            evict_at,
            provenance,
            now,
            response,
        } => {
            let document_id = worker.document_id(scope, &partition);
            let context = worker.context(&provenance, now);
            let result = runtime.block_on(worker.put(
                document_id,
                scope,
                &partition,
                &address,
                &value,
                evict_at,
                &context,
            ));
            send_result(response, result, status);
        }
        Command::Mutate {
            scope,
            partition,
            operations,
            provenance,
            now,
            response,
        } => {
            let document_id = worker.document_id(scope, &partition);
            let context = worker.context(&provenance, now);
            let result = runtime.block_on(worker.mutate(
                document_id,
                scope,
                &partition,
                &operations,
                &context,
            ));
            send_result(response, result, status);
        }
        Command::Delete {
            scope,
            partition,
            address,
            provenance,
            now,
            response,
        } => {
            let document_id = worker.document_id(scope, &partition);
            let context = worker.context(&provenance, now);
            let result =
                runtime.block_on(worker.delete(document_id, scope, &partition, &address, &context));
            send_result(response, result, status);
        }
        Command::PurgeExpired { now, response } => {
            let result = runtime.block_on(worker.purge_expired(now));
            send_result(response, result, status);
        }
        Command::Clear {
            scope,
            partition,
            provenance,
            now,
            response,
        } => {
            let document_id = worker.document_id(scope, &partition);
            let context = worker.context(&provenance, now);
            let result = runtime.block_on(worker.clear(document_id, scope, &partition, &context));
            send_result(response, result, status);
        }
        Command::ListHistory {
            scope,
            partition,
            address,
            before_seq,
            limit,
            response,
        } => {
            let document_id = worker.document_id(scope, &partition);
            let result = runtime.block_on(worker.list_history(
                document_id,
                scope,
                &partition,
                address.as_ref(),
                before_seq,
                limit,
            ));
            send_result(response, result, status);
        }
        Command::ListProjects {
            cursor,
            limit,
            now,
            response,
        } => {
            let result = runtime.block_on(worker.list_projects(cursor.as_deref(), limit, now));
            send_result(response, result, status);
        }
        Command::ListProjectAddresses {
            project,
            cursor,
            limit,
            now,
            response,
        } => {
            let result = runtime.block_on(worker.list_project_addresses(
                &project,
                cursor.as_deref(),
                limit,
                now,
            ));
            send_result(response, result, status);
        }
        Command::ListVaultEntries {
            cursor,
            limit,
            now,
            response,
        } => {
            let result = runtime.block_on(worker.list_vault_entries(cursor.as_deref(), limit, now));
            send_result(response, result, status);
        }
        Command::ExportRevision { response } => {
            let result = runtime
                .block_on(worker.verify_live_inventory())
                .map(|()| worker.verified.head);
            send_result(response, result, status);
        }
        Command::Shutdown => return false,
    }
    true
}

struct StoreWorker {
    connection: Connection,
    device: VaultMetadata,
    secrets: InstallationSecrets,
    lock_file: fs::File,
    verified: VerifiedStoreState,
    verifying_key: crate::vault::signature::PreparedVerifyingKey,
}

/// The only freshness/scheduling authority during a lease. Never reconstruct
/// this from mutable SQL rows except during full startup verification.
#[derive(Default, Eq, PartialEq)]
struct VerifiedStoreState {
    head: Option<[u8; 32]>,
    documents: BTreeMap<DocumentId, VerifiedDocument>,
    manifest_digest: Option<[u8; 32]>,
}

#[derive(Clone, Eq, PartialEq)]
struct VerifiedDocument {
    row: DocumentRow,
    snapshot_digest: [u8; 32],
    snapshot_bytes: u64,
}

impl VerifiedDocument {
    fn from_legacy(commit: &ProtectedCommit, snapshot_bytes: u64) -> Self {
        Self {
            row: DocumentRow {
                vault_id: commit.vault_id,
                document_id: commit.document_id,
                scope: commit.scope,
                generation: commit.generation,
                key_epoch: commit.key_epoch,
                wrapped_key_digest: commit.wrapped_key_digest,
                current_commit_id: commit.commit_id,
                next_eviction: commit.next_eviction,
            },
            snapshot_digest: commit.snapshot_digest,
            snapshot_bytes,
        }
    }
}

/// One row of `documents`, which always describes the document's current
/// state rather than any earlier generation.
#[derive(Clone, Debug, Eq, PartialEq)]
struct DocumentRow {
    vault_id: crate::vault::VaultId,
    document_id: DocumentId,
    scope: DocumentKind,
    generation: u64,
    key_epoch: u64,
    wrapped_key_digest: [u8; 32],
    current_commit_id: [u8; 32],
    next_eviction: Option<u64>,
}

struct LoadedDocument {
    document: SecretDocument,
    head: DocumentHead,
}

/// Persisted position of one document. A mutation compares and swaps against
/// it, so one generation can never be written twice and the wrapped key it
/// replaces is exactly the one that was loaded. It keeps the verified
/// envelope and its unwrapped key so a mutation can carry the history log
/// forward without loading the document a second time.
struct DocumentHead {
    current_commit_id: [u8; 32],
    generation: u64,
    key_epoch: u64,
    wrapped_dek: Vec<u8>,
    envelope: EncryptedSnapshot,
    data_key: crate::security::memory::LockedKey<32>,
}

impl StoreWorker {
    fn context<'a>(&self, provenance: &'a Provenance, now: u64) -> MutationContext<'a> {
        MutationContext {
            now,
            provenance,
            device_key_id: self.device.device_key_id(),
        }
    }

    fn document_id(&self, kind: DocumentKind, partition: &[u8]) -> DocumentId {
        let mut mac = Hmac::<Sha256>::new_from_slice(self.secrets.index_key())
            .expect("HMAC accepts a 256-bit vault index key");
        mac.update(b"factorseal/document-id/v3\0");
        mac.update(self.device.device_vault_id().as_bytes());
        mac.update(&(kind.as_str().len() as u64).to_be_bytes());
        mac.update(kind.as_str().as_bytes());
        mac.update(&(partition.len() as u64).to_be_bytes());
        mac.update(partition);
        DocumentId::from_bytes(mac.finalize().into_bytes().into())
    }

    async fn open(root: &Path, unsealed: UnsealedVault) -> VaultResult<Self> {
        let bootstrap_started = Instant::now();
        let opened_result = open_store(root, unsealed).await;
        crate::timing::record(
            "store_open",
            "bootstrap_database",
            bootstrap_started,
            if opened_result.is_ok() { "ok" } else { "error" },
        );
        let opened = opened_result?;
        let verifying_key =
            crate::vault::signature::PreparedVerifyingKey::new(opened.device.public_signing_key())?;
        let mut worker = Self {
            connection: opened.connection,
            device: opened.device,
            secrets: opened.secrets,
            lock_file: opened.lock_file,
            verified: VerifiedStoreState::default(),
            verifying_key,
        };
        let verification_started = Instant::now();
        let state_result = worker.initialize_current_state().await;
        crate::timing::record_result(
            "store_open",
            "verify_current_state",
            verification_started,
            &state_result,
        );
        state_result?;
        let purge_started = Instant::now();
        let purge_result = worker.purge_expired(unix_time()?).await;
        crate::timing::record(
            "store_open",
            "purge_expired",
            purge_started,
            if purge_result.is_ok() { "ok" } else { "error" },
        );
        purge_result?;
        Box::pin(worker.migrate_personal_document()).await?;
        Ok(worker)
    }

    async fn migrate_personal_document(&mut self) -> VaultResult<()> {
        let personal_partition = crate::personal::PERSONAL_SECRET_NAMESPACE;
        let personal_id = self.document_id(DocumentKind::LocalKeyring, personal_partition);
        if let Some(LoadedDocument { mut document, head }) = self
            .load_document(
                personal_id,
                DocumentKind::LocalKeyring,
                Some(personal_partition),
            )
            .await?
        {
            let mutation = match document.migrate_personal()? {
                Some(mutation) => Some(mutation),
                None => document.migrate_personal_replicas()?,
            };
            let Some(mutation) = mutation else {
                return Ok(());
            };
            let provenance = Provenance::service(ServiceReason::PersonalMigration);
            let context = self.context(&provenance, unix_time()?);
            self.commit_mutation(
                personal_id,
                DocumentKind::LocalKeyring,
                Some(head),
                mutation,
                &context,
            )
            .await?;
        }
        Ok(())
    }

    async fn get(
        &mut self,
        document_id: DocumentId,
        scope: DocumentKind,
        partition: &[u8],
        address: &SecretAddress,
        now: u64,
    ) -> VaultResult<Option<StoredSecret>> {
        let Some(LoadedDocument { mut document, head }) = self
            .load_document(document_id, scope, Some(partition))
            .await?
        else {
            return Ok(None);
        };
        let (read, expires_at) = document.get_with_deadline(address, now)?;
        match read {
            SecretRead::Missing => Ok(None),
            SecretRead::Value(value) => Ok(Some(StoredSecret {
                value: crate::security::LockedBytes::from_zeroizing(document.public_value(value)?)?,
                expires_at,
            })),
            SecretRead::Conflict => Err(VaultError::Conflict),
            SecretRead::Expired => {
                let expiry = EXPIRY;
                let context = self.context(&expiry, now);
                let mutation = document.expire(address)?.ok_or_else(|| {
                    VaultError::InvalidData("expired secret disappeared during deletion".to_owned())
                })?;
                self.commit_mutation(document_id, scope, Some(head), mutation, &context)
                    .await?;
                Ok(None)
            }
        }
    }

    /// Read several addresses from one document load. Unlike `get`, this
    /// never writes: an expired record reads as absent and is left for the
    /// eviction sweep.
    async fn get_many(
        &mut self,
        document_id: DocumentId,
        scope: DocumentKind,
        partition: &[u8],
        addresses: &[SecretAddress],
        now: u64,
    ) -> VaultResult<SecretValues> {
        let Some(LoadedDocument { document, .. }) = self
            .load_document(document_id, scope, Some(partition))
            .await?
        else {
            return Ok(addresses.iter().map(|_| None).collect());
        };
        addresses
            .iter()
            .map(|address| match document.get(address, now)? {
                SecretRead::Value(value) => Ok(Some(crate::security::LockedBytes::from_zeroizing(
                    document.public_value(value)?,
                )?)),
                SecretRead::Missing | SecretRead::Expired => Ok(None),
                SecretRead::Conflict => Err(VaultError::Conflict),
            })
            .collect()
    }

    // Every argument is a distinct, required input of one write.
    #[allow(clippy::too_many_arguments)]
    async fn put(
        &mut self,
        document_id: DocumentId,
        scope: DocumentKind,
        partition: &[u8],
        address: &SecretAddress,
        value: &[u8],
        evict_at: Option<u64>,
        context: &MutationContext<'_>,
    ) -> VaultResult<()> {
        let (mut document, head) = match self
            .load_document(document_id, scope, Some(partition))
            .await?
        {
            Some(loaded) => (loaded.document, Some(loaded.head)),
            None => (
                SecretDocument::new(self.device.actor_id(), scope, partition)?,
                None,
            ),
        };
        let mutation = document.put(address, value, evict_at, context)?;
        self.commit_mutation(document_id, scope, head, mutation, context)
            .await
    }

    async fn mutate(
        &mut self,
        document_id: DocumentId,
        scope: DocumentKind,
        partition: &[u8],
        operations: &[DocumentOperation],
        context: &MutationContext<'_>,
    ) -> VaultResult<()> {
        let (mut document, head) = match self
            .load_document(document_id, scope, Some(partition))
            .await?
        {
            Some(loaded) => (loaded.document, Some(loaded.head)),
            None if operations
                .iter()
                .any(|operation| matches!(operation, DocumentOperation::Put { .. })) =>
            {
                (
                    SecretDocument::new(self.device.actor_id(), scope, partition)?,
                    None,
                )
            }
            None => return Ok(()),
        };
        let Some(mutation) = document.apply(operations, context)? else {
            return Ok(());
        };
        self.commit_mutation(document_id, scope, head, mutation, context)
            .await
    }

    async fn delete(
        &mut self,
        document_id: DocumentId,
        scope: DocumentKind,
        partition: &[u8],
        address: &SecretAddress,
        context: &MutationContext<'_>,
    ) -> VaultResult<bool> {
        let Some(LoadedDocument { mut document, head }) = self
            .load_document(document_id, scope, Some(partition))
            .await?
        else {
            return Ok(false);
        };
        let Some(mutation) = document.delete(address)? else {
            return Ok(false);
        };
        self.commit_mutation(document_id, scope, Some(head), mutation, context)
            .await?;
        Ok(true)
    }

    /// Remove every record whose eviction deadline has passed, in every
    /// document kind. Only signed, startup-verified deadlines schedule work;
    /// changing an SQL hint cannot hide a document from the sweep.
    async fn purge_expired(&mut self, now: u64) -> VaultResult<usize> {
        self.verify_live_inventory().await?;
        let due: Vec<_> = self
            .verified
            .documents
            .values()
            .filter(|document| {
                document
                    .row
                    .next_eviction
                    .is_some_and(|deadline| deadline <= now)
            })
            .map(|document| (document.row.document_id, document.row.scope))
            .collect();

        let expiry = EXPIRY;
        let context = self.context(&expiry, now);
        let mut changed = 0;
        for (document_id, kind) in due {
            let Some(LoadedDocument { mut document, head }) =
                self.load_document(document_id, kind, None).await?
            else {
                continue;
            };
            if let Some(mutation) = document.purge_expired(now)? {
                self.commit_mutation(document_id, kind, Some(head), mutation, &context)
                    .await?;
                changed += 1;
            }
        }
        Ok(changed)
    }

    async fn clear(
        &mut self,
        document_id: DocumentId,
        scope: DocumentKind,
        partition: &[u8],
        context: &MutationContext<'_>,
    ) -> VaultResult<usize> {
        let Some(LoadedDocument { mut document, head }) = self
            .load_document(document_id, scope, Some(partition))
            .await?
        else {
            return Ok(0);
        };
        let Some((count, mutation)) = document.clear()? else {
            return Ok(0);
        };
        self.commit_mutation(document_id, scope, Some(head), mutation, context)
            .await?;
        Ok(count)
    }

    #[allow(clippy::too_many_lines)]
    async fn list_vault_entries(
        &mut self,
        cursor: Option<&str>,
        limit: u16,
        now: u64,
    ) -> VaultResult<StorePage<VaultEntryMetadata>> {
        self.verify_live_inventory().await?;
        let documents: Vec<_> = self
            .verified
            .documents
            .values()
            .filter(|document| document.row.scope != DocumentKind::Authorization)
            .map(|document| (document.row.document_id, document.row.scope))
            .collect();

        let expiry = EXPIRY;
        let context = self.context(&expiry, now);
        let mut entries = Vec::new();
        for (document_id, document_kind) in documents {
            let Some(LoadedDocument { mut document, head }) =
                self.load_document(document_id, document_kind, None).await?
            else {
                continue;
            };
            if let Some(mutation) = document.purge_expired(now)? {
                self.commit_mutation(document_id, document_kind, Some(head), mutation, &context)
                    .await?;
            }
            let partition = document.partition().to_vec();
            let mut keyring_items = std::collections::HashMap::new();
            if document_kind == DocumentKind::LinuxSecretService
                && partition == crate::vault::secret_service_data::NAMESPACE
            {
                use crate::vault::secret_service_data::{
                    INDEX_ITEM, Index, access_project, service_target,
                };
                let index_address = SecretAddress::new(INDEX_ITEM, None)?;
                let bytes = match document.get(&index_address, now)? {
                    crate::vault::document::SecretRead::Value(value) => Some(value),
                    _ => None,
                };
                for item in Index::decode(bytes.as_ref().map(|value| value.as_slice()))?.items {
                    let project = access_project(&service_target(&item.attributes)).0;
                    keyring_items.insert(format!("item/{}", item.id), (item.label, project));
                }
            }
            for (storage_key, address) in document.addresses()? {
                if document_kind == DocumentKind::NetworkManagerWifi
                    && address
                        .as_local()
                        .is_some_and(|(_, field)| field == Some("connection-name"))
                {
                    continue;
                }
                if document_kind == DocumentKind::LinuxSecretService
                    && address.as_local()
                        == Some((crate::vault::secret_service_data::INDEX_ITEM, None))
                {
                    continue;
                }
                let summary = document.personal_summary(&address, now)?;
                let (
                    mut display_name,
                    display_type,
                    display_username,
                    display_website,
                    updated_at,
                    favorite,
                ) = summary
                    .map(|s| {
                        (
                            Some(s.title),
                            Some(s.kind),
                            s.username,
                            s.website,
                            Some(s.updated_at),
                            s.favorite,
                        )
                    })
                    .unwrap_or_default();
                if document_kind == DocumentKind::NetworkManagerWifi
                    && let Some((uuid, _)) = address.as_local()
                {
                    let name = SecretAddress::new(uuid, Some("connection-name".into()))?;
                    if let crate::vault::document::SecretRead::Value(value) =
                        document.get(&name, now)?
                    {
                        display_name = std::str::from_utf8(&value).ok().map(str::to_owned);
                    }
                }
                let access_project = address.as_local().and_then(|(item, field)| {
                    if field.is_some() {
                        return None;
                    }
                    keyring_items.get(item).map(|(label, project)| {
                        display_name = Some(label.clone());
                        project.clone()
                    })
                });
                entries.push((
                    self.vault_entry_cursor(document_kind, document_id, &storage_key),
                    VaultEntryMetadata {
                        access_project,
                        display_name,
                        display_type,
                        display_username,
                        display_website,
                        updated_at,
                        favorite,
                        document_kind,
                        partition: partition.clone(),
                        address,
                    },
                ));
            }
        }
        entries.sort_unstable_by(|left, right| left.0.cmp(&right.0));
        if entries.windows(2).any(|pair| pair[0].0 == pair[1].0) {
            return Err(VaultError::InvalidData(
                "duplicate vault inventory cursors".to_owned(),
            ));
        }
        Ok(paginate(entries, cursor, limit))
    }

    fn vault_entry_cursor(
        &self,
        document_kind: DocumentKind,
        document_id: DocumentId,
        storage_key: &str,
    ) -> String {
        let mut mac = Hmac::<Sha256>::new_from_slice(self.secrets.index_key())
            .expect("HMAC accepts a 256-bit vault index key");
        mac.update(b"factorseal/vault-entry-cursor/v1\0");
        mac.update(document_kind.as_str().as_bytes());
        mac.update(document_id.as_bytes());
        mac.update(storage_key.as_bytes());
        URL_SAFE_NO_PAD.encode(mac.finalize().into_bytes())
    }

    async fn list_projects(
        &mut self,
        cursor: Option<&str>,
        limit: u16,
        now: u64,
    ) -> VaultResult<StorePage<String>> {
        self.verify_live_inventory().await?;
        let document_ids: Vec<_> = self
            .verified
            .documents
            .values()
            .filter(|document| document.row.scope == DocumentKind::SecretSpecProject)
            .map(|document| document.row.document_id)
            .collect();

        let expiry = EXPIRY;
        let context = self.context(&expiry, now);
        let mut projects = Vec::with_capacity(document_ids.len());
        for document_id in document_ids {
            let Some(LoadedDocument { mut document, head }) = self
                .load_document(document_id, DocumentKind::SecretSpecProject, None)
                .await?
            else {
                continue;
            };
            let project = String::from_utf8(document.partition().to_vec()).map_err(|_| {
                VaultError::InvalidData("project document partition is not UTF-8".to_owned())
            })?;
            SecretSpecAddress::convention(&project, "default", "validation")?;
            if let Some(mutation) = document.purge_expired(now)? {
                self.commit_mutation(
                    document_id,
                    DocumentKind::SecretSpecProject,
                    Some(head),
                    mutation,
                    &context,
                )
                .await?;
            }
            if !document.addresses()?.is_empty() {
                projects.push((project.clone(), project));
            }
        }
        projects.sort_unstable_by(|left, right| left.0.cmp(&right.0));
        if projects.windows(2).any(|pair| pair[0].0 == pair[1].0) {
            return Err(VaultError::InvalidData(
                "duplicate durable project partitions".to_owned(),
            ));
        }
        Ok(paginate(projects, cursor, limit))
    }

    async fn list_project_addresses(
        &mut self,
        project: &str,
        cursor: Option<&str>,
        limit: u16,
        now: u64,
    ) -> VaultResult<StorePage<SecretSpecAddress>> {
        let document_id = self.document_id(DocumentKind::SecretSpecProject, project.as_bytes());
        let Some(LoadedDocument { mut document, head }) = self
            .load_document(
                document_id,
                DocumentKind::SecretSpecProject,
                Some(project.as_bytes()),
            )
            .await?
        else {
            return Ok(StorePage {
                items: Vec::new(),
                next_cursor: None,
            });
        };
        if let Some(mutation) = document.purge_expired(now)? {
            let expiry = EXPIRY;
            let context = self.context(&expiry, now);
            self.commit_mutation(
                document_id,
                DocumentKind::SecretSpecProject,
                Some(head),
                mutation,
                &context,
            )
            .await?;
        }
        let mut addresses = Vec::new();
        for (storage_key, address) in document.addresses()? {
            let address = address.as_secret_spec().cloned().ok_or_else(|| {
                VaultError::InvalidData(
                    "durable project document contains a local address".to_owned(),
                )
            })?;
            if address
                .project()
                .is_some_and(|address_project| address_project != project)
            {
                return Err(VaultError::InvalidData(
                    "durable project address belongs to another project".to_owned(),
                ));
            }
            addresses.push((storage_key, address));
        }
        Ok(paginate(addresses, cursor, limit))
    }

    async fn list_history(
        &mut self,
        document_id: DocumentId,
        scope: DocumentKind,
        partition: &[u8],
        address: Option<&SecretAddress>,
        before_seq: Option<u64>,
        limit: u16,
    ) -> VaultResult<HistoryPage> {
        let Some(log) = self
            .load_history(document_id, scope, Some(partition))
            .await?
        else {
            return Ok(HistoryPage {
                items: Vec::new(),
                next_before_seq: None,
            });
        };
        let mut entries: Vec<HistoryEntry> = log
            .entries()
            .iter()
            .filter(|entry| address.is_none_or(|address| entry.address == *address))
            .filter(|entry| before_seq.is_none_or(|before| entry.seq < before))
            .cloned()
            .collect();
        entries.sort_unstable_by_key(|entry| std::cmp::Reverse(entry.seq));
        let has_more = entries.len() > usize::from(limit);
        entries.truncate(usize::from(limit));
        let next_before_seq = has_more
            .then(|| entries.last().map(|entry| entry.seq))
            .flatten();
        Ok(HistoryPage {
            items: entries,
            next_before_seq,
        })
    }
}

fn paginate<T>(entries: Vec<(String, T)>, cursor: Option<&str>, limit: u16) -> StorePage<T> {
    let mut page: Vec<_> = entries
        .into_iter()
        .filter(|(key, _)| cursor.is_none_or(|cursor| key.as_str() > cursor))
        .take(usize::from(limit) + 1)
        .collect();
    let has_more = page.len() > usize::from(limit);
    if has_more {
        page.pop();
    }
    let next_cursor = has_more.then(|| {
        page.last()
            .expect("a positive page limit returns an item before a cursor")
            .0
            .clone()
    });
    StorePage {
        items: page.into_iter().map(|(_, item)| item).collect(),
        next_cursor,
    }
}

impl Drop for StoreWorker {
    fn drop(&mut self) {
        let _ = self.lock_file.unlock();
    }
}

fn unix_time() -> VaultResult<u64> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .map_err(|error| VaultError::Database(error.to_string()))
}

#[cfg(all(test, feature = "hardware"))]
mod tests;
