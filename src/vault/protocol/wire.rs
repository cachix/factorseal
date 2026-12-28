use std::fmt;
#[cfg(feature = "vault-store")]
use std::io;

use crate::security::LockedBytes;
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use serde::{Deserialize, Serialize};
#[cfg(feature = "vault-store")]
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::vault::encoding::base64_bytes;
use crate::vault::{
    DeclaredApplication, DocumentKind, HistoryEntry, SecretAddress, SecretSpecAddress, VaultError,
    VaultResult,
};

// Version 17 adds personal-item usernames and favorites to inventory and marks awaited approvals.
// Version 18 adds caller-declared launch chains and single-use write approvals.
// Version 19 adds the access log.
pub(super) const PROTOCOL_VERSION: u8 = 19;
pub(super) const REQUEST_ID_BYTES: usize = 16;
pub(super) const MAX_MESSAGE_BYTES: usize = 1024 * 1024;
/// Maximum bounded wait accepted by [`VaultAction::WaitPermissions`].
pub const MAX_PERMISSION_WAIT_MS: u64 = 5_000;
/// How long a single-use write permission waits for its write. See
/// [`VaultAction::ApprovePermission`].
pub const SINGLE_USE_GRANT_SECONDS: u64 = 300;
/// Maximum number of executables in
/// [`VaultApplicationContext::declared_launch_chain`].
pub const MAX_DECLARED_LAUNCH_CHAIN: usize = 4;
/// Maximum number of metadata-only entries returned by one list request.
///
/// Eight complete native SecretSpec addresses still fit below the one-MiB
/// response bound even when every address component requires JSON escaping.
pub const MAX_LIST_PAGE_SIZE: u16 = 8;
/// Maximum number of history entries returned by one history request.
///
/// An entry carries a full native address, a caller principal with three
/// identity components, and bounded declared context. Four such entries still
/// fit below the one-MiB response bound when every string requires JSON
/// escaping.
pub const MAX_HISTORY_PAGE_SIZE: u16 = 4;
const MAX_IDENTITY_COMPONENT_BYTES: usize = 4 * 1024;
const MAX_APPLICATION_COMPONENT_BYTES: usize = 4 * 1024;
const MAX_APPLICATION_BASE_DIR_BYTES: usize = 32 * 1024;
const MAX_NAMESPACE_BYTES: usize = 4 * 1024;
const MAX_MUTATIONS_PER_REQUEST: usize = 64;
const MAX_PERMISSION_ID_BYTES: usize = 128;
#[cfg(feature = "vault-store")]
const CALLER_FINGERPRINT_DOMAIN: &[u8] = b"factorseal/caller-identity/v1\0";

/// Platform that authenticated one local IPC caller.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
#[non_exhaustive]
pub enum CallerPlatform {
    Android,
    Ios,
    Linux,
    Macos,
    Windows,
}

/// Transport-authenticated application identity. These fields must be
/// produced by the platform adapter, not trusted from the request body.
#[derive(Clone, Debug, Eq, Hash, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CallerIdentity {
    platform: CallerPlatform,
    user_id: String,
    application_id: String,
    executable_digest: [u8; 32],
    signer_id: Option<String>,
}

impl CallerIdentity {
    pub fn new(
        platform: CallerPlatform,
        user_id: impl Into<String>,
        application_id: impl Into<String>,
        executable_digest: [u8; 32],
        signer_id: Option<String>,
    ) -> VaultResult<Self> {
        let identity = Self {
            platform,
            user_id: user_id.into(),
            application_id: application_id.into(),
            executable_digest,
            signer_id,
        };
        identity.validate()?;
        Ok(identity)
    }

    #[must_use]
    pub const fn platform(&self) -> CallerPlatform {
        self.platform
    }

    #[must_use]
    pub fn user_id(&self) -> &str {
        &self.user_id
    }

    #[must_use]
    pub fn application_id(&self) -> &str {
        &self.application_id
    }

    #[must_use]
    pub const fn executable_digest(&self) -> &[u8; 32] {
        &self.executable_digest
    }

    #[must_use]
    pub fn signer_id(&self) -> Option<&str> {
        self.signer_id.as_deref()
    }

    #[cfg(feature = "vault-store")]
    pub(super) fn fingerprint(&self) -> [u8; 32] {
        let mut digest = Sha256::new();
        digest.update(CALLER_FINGERPRINT_DOMAIN);
        digest.update([match self.platform {
            CallerPlatform::Android => 4,
            CallerPlatform::Ios => 5,
            CallerPlatform::Linux => 1,
            CallerPlatform::Macos => 2,
            CallerPlatform::Windows => 3,
        }]);
        append_digest_bytes(&mut digest, self.user_id.as_bytes());
        append_digest_bytes(&mut digest, self.application_id.as_bytes());
        digest.update(self.executable_digest);
        if let Some(signer_id) = &self.signer_id {
            digest.update([1]);
            append_digest_bytes(&mut digest, signer_id.as_bytes());
        } else {
            digest.update([0]);
        }
        digest.finalize().into()
    }

    pub(super) fn validate(&self) -> VaultResult<()> {
        validate_identity_component("user ID", &self.user_id)?;
        validate_identity_component("application ID", &self.application_id)?;
        if let Some(signer_id) = &self.signer_id {
            validate_identity_component("signer ID", signer_id)?;
        }
        Ok(())
    }
}

/// Replay-resistant request identifier.
#[derive(Clone, Copy, Eq, Hash, PartialEq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct RequestId([u8; REQUEST_ID_BYTES]);

impl RequestId {
    pub fn random() -> VaultResult<Self> {
        let mut bytes = [0_u8; REQUEST_ID_BYTES];
        getrandom::fill(&mut bytes)?;
        Ok(Self(bytes))
    }

    #[must_use]
    pub const fn from_bytes(bytes: [u8; REQUEST_ID_BYTES]) -> Self {
        Self(bytes)
    }
}

impl fmt::Debug for RequestId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_tuple("RequestId")
            .field(&URL_SAFE_NO_PAD.encode(self.0))
            .finish()
    }
}

/// Wire representation of Factorseal item/field coordinates.
#[derive(Clone, Debug, Eq, Hash, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WireSecretAddress {
    pub item: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub field: Option<String>,
}

impl WireSecretAddress {
    #[must_use]
    pub fn new(item: impl Into<String>, field: Option<String>) -> Self {
        Self {
            item: item.into(),
            field,
        }
    }

    /// Validate the public wire address without performing an keyring request.
    pub fn validate(&self) -> VaultResult<()> {
        self.resolve().map(|_| ())
    }

    pub(super) fn resolve(&self) -> VaultResult<SecretAddress> {
        SecretAddress::new(self.item.clone(), self.field.clone())
    }
}

/// Secret bytes held in locked, guarded memory. They travel as base64.
#[derive(Serialize, Deserialize)]
#[serde(transparent)]
pub struct WireSecret(#[serde(with = "locked_base64")] LockedBytes);

impl fmt::Debug for WireSecret {
    /// Requests and responses carry this type and derive `Debug`, so a
    /// derived one would put plaintext into every `{:?}` panic message,
    /// assertion failure, and log line that formats them.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("WireSecret([REDACTED])")
    }
}

impl WireSecret {
    pub fn new(bytes: Vec<u8>) -> VaultResult<Self> {
        LockedBytes::from_zeroizing(Zeroizing::new(bytes)).map(Self)
    }

    /// Transfer already locked storage without copying or relocking it.
    #[must_use]
    pub fn from_locked(bytes: LockedBytes) -> Self {
        Self(bytes)
    }

    #[must_use]
    pub fn into_locked(self) -> LockedBytes {
        self.0
    }

    #[must_use]
    pub fn expose(&self) -> &[u8] {
        &self.0
    }
}

mod locked_base64 {
    use super::LockedBytes;
    use base64::{Engine as _, engine::general_purpose::STANDARD};
    use serde::{Deserializer, Serializer, de::Visitor, ser::Error as _};

    pub(super) fn serialize<S: Serializer>(
        value: &LockedBytes,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        let size = base64::encoded_len(value.len(), true)
            .ok_or_else(|| S::Error::custom("secret is too large"))?;
        let mut encoded = LockedBytes::zeroed(size).map_err(S::Error::custom)?;
        STANDARD
            .encode_slice(value, &mut encoded)
            .map_err(S::Error::custom)?;
        let text = std::str::from_utf8(&encoded).map_err(S::Error::custom)?;
        serializer.serialize_str(text)
    }
    fn decode<E: serde::de::Error>(encoded: &str) -> Result<LockedBytes, E> {
        if !encoded.len().is_multiple_of(4) {
            return Err(E::custom("invalid base64 secret"));
        }
        let padding = if encoded.ends_with("==") {
            2
        } else {
            usize::from(encoded.ends_with('='))
        };
        let size = (encoded.len() / 4 * 3)
            .checked_sub(padding)
            .ok_or_else(|| E::custom("invalid base64 secret"))?;
        let mut value = LockedBytes::zeroed(size).map_err(E::custom)?;
        let written = STANDARD
            .decode_slice(encoded, &mut value)
            .map_err(|_| E::custom("invalid base64 secret"))?;
        if written != size {
            return Err(E::custom("invalid base64 length"));
        }
        Ok(value)
    }
    pub(super) fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<LockedBytes, D::Error> {
        struct SecretVisitor;
        impl Visitor<'_> for SecretVisitor {
            type Value = LockedBytes;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("a base64 secret")
            }
            fn visit_str<E: serde::de::Error>(self, v: &str) -> Result<Self::Value, E> {
                decode(v)
            }
            fn visit_string<E: serde::de::Error>(self, v: String) -> Result<Self::Value, E> {
                decode(&zeroize::Zeroizing::new(v))
            }
        }
        deserializer.deserialize_str(SecretVisitor)
    }
}

/// Versioned request sent over an authenticated local transport.
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VaultRequest {
    version: u8,
    request_id: RequestId,
    /// Caller-declared application metadata for display and audit. This is
    /// never transport-authenticated identity or authorization input.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    application: Option<VaultApplicationContext>,
    pub action: VaultAction,
}

/// Caller-declared application metadata forwarded by integrations such as
/// SecretSpec. The transport-authenticated [`CallerIdentity`] remains the only
/// application principal used for grants.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VaultApplicationContext {
    pub project: Option<String>,
    pub profile: Option<String>,
    pub base_dir: Option<String>,
    pub reason: Option<String>,
    /// Caller-requested default for the permission lifetime. This remains
    /// display context until the user chooses and signs the actual duration.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub requested_permission_duration_seconds: Option<u64>,
    /// Caller-declared executables that launched the caller, nearest first:
    /// for the SecretSpec provider, `secretspec` and then whatever ran it.
    /// Display context only. The caller reads it from the process table, and
    /// a parent process can be named arbitrarily at creation on Windows, so
    /// it never affects grants, matching or the caller's fingerprint. A grant
    /// approved for such a request still binds the transport-authenticated
    /// caller (the provider), not these executables.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub declared_launch_chain: Vec<String>,
}

impl VaultApplicationContext {
    pub fn new(
        project: Option<String>,
        profile: Option<String>,
        base_dir: Option<String>,
        reason: Option<String>,
    ) -> VaultResult<Self> {
        let context = Self {
            project,
            profile,
            base_dir,
            reason,
            requested_permission_duration_seconds: None,
            declared_launch_chain: Vec::new(),
        };
        context.validate()?;
        Ok(context)
    }

    pub fn with_requested_permission_duration_seconds(
        mut self,
        duration: Option<u64>,
    ) -> VaultResult<Self> {
        self.requested_permission_duration_seconds = duration;
        self.validate()?;
        Ok(self)
    }

    pub fn with_declared_launch_chain(mut self, chain: Vec<String>) -> VaultResult<Self> {
        self.declared_launch_chain = chain;
        self.validate()?;
        Ok(self)
    }

    fn validate(&self) -> VaultResult<()> {
        for (name, value) in [
            ("project", self.project.as_deref()),
            ("profile", self.profile.as_deref()),
        ] {
            if let Some(value) = value
                && (value.is_empty() || value.len() > MAX_APPLICATION_COMPONENT_BYTES)
            {
                return Err(VaultError::Protocol(format!(
                    "application {name} is empty or too long"
                )));
            }
        }
        if self
            .base_dir
            .as_ref()
            .is_some_and(|value| value.len() > MAX_APPLICATION_BASE_DIR_BYTES)
        {
            return Err(VaultError::Protocol(
                "application base directory is too long".to_owned(),
            ));
        }
        if let Some(base_dir) = &self.base_dir
            && !std::path::Path::new(base_dir).is_absolute()
        {
            return Err(VaultError::Protocol(
                "application base directory must be absolute".to_owned(),
            ));
        }
        if self
            .reason
            .as_ref()
            .is_some_and(|value| value.len() > MAX_APPLICATION_COMPONENT_BYTES)
        {
            return Err(VaultError::Protocol(
                "application reason is too long".to_owned(),
            ));
        }
        if self.requested_permission_duration_seconds == Some(0) {
            return Err(VaultError::Protocol(
                "requested permission duration must be positive".to_owned(),
            ));
        }
        if self.declared_launch_chain.len() > MAX_DECLARED_LAUNCH_CHAIN
            || self
                .declared_launch_chain
                .iter()
                .any(|value| value.is_empty() || value.len() > MAX_APPLICATION_COMPONENT_BYTES)
        {
            return Err(VaultError::Protocol(
                "declared launch chain is too long or has an empty entry".to_owned(),
            ));
        }
        Ok(())
    }
}

impl VaultRequest {
    pub fn new(action: VaultAction) -> VaultResult<Self> {
        Ok(Self {
            version: PROTOCOL_VERSION,
            request_id: RequestId::random()?,
            application: None,
            action,
        })
    }

    pub fn new_with_application(
        action: VaultAction,
        application: VaultApplicationContext,
    ) -> VaultResult<Self> {
        application.validate()?;
        Ok(Self {
            version: PROTOCOL_VERSION,
            request_id: RequestId::random()?,
            application: Some(application),
            action,
        })
    }

    #[must_use]
    pub const fn with_id(request_id: RequestId, action: VaultAction) -> Self {
        Self {
            version: PROTOCOL_VERSION,
            request_id,
            application: None,
            action,
        }
    }

    #[must_use]
    pub const fn request_id(&self) -> RequestId {
        self.request_id
    }

    #[must_use]
    pub const fn application(&self) -> Option<&VaultApplicationContext> {
        self.application.as_ref()
    }

    pub fn decode(bytes: &[u8]) -> VaultResult<Self> {
        Self::decode_inner(bytes).inspect_err(|_| {
            crate::security::events::record(crate::security::events::Kind::MalformedRequest);
        })
    }

    fn decode_inner(bytes: &[u8]) -> VaultResult<Self> {
        if bytes.len() > MAX_MESSAGE_BYTES {
            return Err(VaultError::Protocol("request is too large".to_owned()));
        }
        let request: Self = serde_json::from_slice(bytes)
            .map_err(|error| VaultError::Protocol(error.to_string()))?;
        request.validate_fields()?;
        Ok(request)
    }

    pub fn encode(&self) -> VaultResult<LockedBytes> {
        self.validate_fields()?;
        crate::security::memory::serialize_locked(self, MAX_MESSAGE_BYTES)
    }

    #[cfg(feature = "vault-store")]
    pub(super) fn validate(&self) -> VaultResult<()> {
        self.validate_fields()?;
        let mut writer = BoundedMessageWriter::new(MAX_MESSAGE_BYTES);
        serde_json::to_writer(&mut writer, self)
            .map_err(|_| VaultError::Protocol("request is too large".to_owned()))?;
        Ok(())
    }

    pub(crate) fn validate_fields(&self) -> VaultResult<()> {
        if self.version != PROTOCOL_VERSION {
            return Err(VaultError::Protocol(
                "unsupported request version".to_owned(),
            ));
        }
        if let Some(application) = &self.application {
            application.validate()?;
        }
        self.action.validate()
    }
}

/// Count serialized bytes without making a second secret-bearing allocation.
/// Direct embedders call `VaultService::handle` without transport framing, so
/// the service must enforce the same bound as `decode` itself.
#[cfg(feature = "vault-store")]
struct BoundedMessageWriter {
    remaining: usize,
}

#[cfg(feature = "vault-store")]
impl BoundedMessageWriter {
    const fn new(maximum: usize) -> Self {
        Self { remaining: maximum }
    }
}

#[cfg(feature = "vault-store")]
impl io::Write for BoundedMessageWriter {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if bytes.len() > self.remaining {
            return Err(io::Error::other("message exceeds configured bound"));
        }
        self.remaining -= bytes.len();
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Operations available to an authenticated local client.
#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "kebab-case", deny_unknown_fields)]
pub enum VaultAction {
    #[cfg(feature = "browser")]
    Browser {
        action: crate::browser::WorkerAction,
    },
    /// Trusted Secret Service bridge. The vault resolves the unique D-Bus
    /// sender itself; the bridge cannot supply an executable identity.
    /// The trusted keyring host verifies that an IPC input recipient is a manager.
    AuthorizeSecretInput {
        sender: String,
    },
    KeyringAccess {
        /// Actual stored item; absent only for legacy bridges or creation.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        entry: Option<SecretAddress>,
        sender: String,
        service: String,
        operation: PermissionOperation,
        action: Option<Box<VaultAction>>,
        pending: Option<String>,
    },

    Status,
    /// List value-free entry metadata across user-facing vault documents.
    /// The service permits this only to the permission manager.
    ListVaultEntries {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        cursor: Option<String>,
        limit: u16,
    },
    /// Read one inventory entry for a portable backup. Permission managers only.
    ExportVaultEntry {
        entry: VaultEntryMetadata,
    },
    /// Restore one portable backup entry. Permission managers only.
    ImportVaultEntry {
        entry: VaultEntryMetadata,
        value: WireSecret,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        evict_at: Option<u64>,
        replace_existing: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        expected_version: Option<[u8; 32]>,
    },
    /// Export a page of passkeys encrypted inside the vault worker. Managers only.
    #[cfg(feature = "browser")]
    ExportPasskeyBackup {
        key: WireSecret,
        cursor: Option<String>,
    },
    /// Validate or restore one encrypted passkey without replacing a credential.
    #[cfg(feature = "browser")]
    RestorePasskeyBackup {
        key: WireSecret,
        entry: crate::vault::PasskeyBackupEntry,
        validate_only: bool,
    },
    /// Read from the durable local keyring.
    Get {
        namespace: Vec<u8>,
        address: WireSecretAddress,
    },
    /// Write to the durable local keyring.
    Put {
        namespace: Vec<u8>,
        address: WireSecretAddress,
        value: WireSecret,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        evict_at: Option<u64>,
    },
    /// Atomically apply ordered durable-keyring mutations to one namespace.
    /// Each entry is authorized independently before the store receives any
    /// mutation, and the store commits the entire group in one generation.
    Mutate {
        namespace: Vec<u8>,
        mutations: Vec<VaultMutation>,
    },
    /// Delete from the durable local keyring.
    Delete {
        namespace: Vec<u8>,
        address: WireSecretAddress,
    },
    /// Clear one durable local-keyring namespace.
    Clear {
        namespace: Vec<u8>,
    },
    /// Read one durable project secret using its full SecretSpec address.
    GetProject {
        project: String,
        address: SecretSpecAddress,
    },
    /// Write one durable project secret using its full SecretSpec address.
    PutProject {
        project: String,
        address: SecretSpecAddress,
        value: WireSecret,
    },
    DeleteProject {
        project: String,
        address: SecretSpecAddress,
    },
    /// List non-empty durable project partitions without returning values.
    ListProjects {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        cursor: Option<String>,
        limit: u16,
    },
    /// List full addresses in one durable project without returning values.
    ListProjectAddresses {
        project: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        cursor: Option<String>,
        limit: u16,
    },
    /// List recorded changes in one durable local-keyring namespace, newest
    /// first, without returning values.
    ListHistory {
        namespace: Vec<u8>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        address: Option<WireSecretAddress>,
        /// Continue below this sequence number.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        cursor: Option<u64>,
        limit: u16,
    },
    /// List recorded changes in one durable project, newest first, without
    /// returning values.
    ListProjectHistory {
        project: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        address: Option<SecretSpecAddress>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        cursor: Option<u64>,
        limit: u16,
    },
    /// List recorded changes in one disposable cache project, newest first,
    /// without returning values.
    ListCacheHistory {
        project: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        address: Option<SecretSpecAddress>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        cursor: Option<u64>,
        limit: u16,
    },
    /// Read from the SecretSpec provider cache.
    GetCache {
        project: String,
        address: SecretSpecAddress,
    },
    /// Write to the SecretSpec provider cache.
    /// Trusted Desktop/CLI saves one interactively entered cache value.
    WriteCacheFromDialog {
        project: String,
        address: SecretSpecAddress,
        value: WireSecret,
        evict_at: Option<u64>,
    },
    PutCache {
        project: String,
        address: SecretSpecAddress,
        value: WireSecret,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        evict_at: Option<u64>,
    },
    /// Delete from the disposable application cache.
    DeleteCache {
        project: String,
        address: SecretSpecAddress,
    },
    /// Clear one disposable application-cache namespace.
    ClearCache {
        project: String,
    },
    Seal {
        namespace: Vec<u8>,
    },
    /// Seal the vault using a disposable-cache namespace grant.
    SealCache {
        project: String,
    },
    ExportRevision,
    ListPermissions,
    /// Continue the same permission revision after the last returned ID.
    ListPermissionsPage {
        revision: u64,
        cursor: String,
    },
    /// Wait until the permission revision changes or the bounded timeout elapses.
    WaitPermissions {
        after_revision: u64,
        timeout_ms: u64,
    },
    /// Wait for one permission owned by this authenticated caller.
    WaitPermission {
        id: String,
        timeout_ms: u64,
    },
    ApprovePermission {
        id: String,
        signature: Vec<u8>,
        /// User-selected permission lifetime. `None` means no expiry,
        /// unless `single_use` is set.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        duration_seconds: Option<u64>,
        /// Allow one write only: the vault removes the permission when it
        /// authorizes the first write, and after `SINGLE_USE_GRANT_SECONDS`
        /// if none comes. Only for a SecretSpec write request, and never
        /// with a duration. The signature covers this choice.
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        single_use: bool,
    },
    DenyPermission {
        id: String,
    },
    RevokePermission {
        id: String,
    },
    /// Reads of secrets by other applications on this device, newest first.
    /// Permission managers only.
    ListAccessLog {
        /// Continue below this record ID.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        cursor: Option<u64>,
    },
}

impl VaultAction {
    // Every action is validated in one exhaustive match so a new variant
    // cannot be forgotten.
    #[allow(clippy::too_many_lines)]
    pub(super) fn validate(&self) -> VaultResult<()> {
        match self {
            #[cfg(feature = "browser")]
            Self::Browser { action } => {
                if Zeroizing::new(
                    serde_json::to_vec(action)
                        .map_err(|_| VaultError::Protocol("invalid browser action".into()))?,
                )
                .len()
                    > crate::browser::MAX_FRAME
                {
                    return Err(VaultError::Protocol("browser action too large".into()));
                }
                Ok(())
            }
            Self::AuthorizeSecretInput { sender } => {
                if sender.starts_with(':') && sender.len() <= 255 {
                    Ok(())
                } else {
                    Err(VaultError::Protocol("invalid input peer".to_owned()))
                }
            }
            Self::KeyringAccess {
                entry,
                sender,
                service,
                action,
                pending,
                ..
            } => {
                if !sender.starts_with(':')
                    || sender.len() > 255
                    || service.is_empty()
                    || service.len() > 1024
                {
                    return Err(VaultError::Protocol(
                        "invalid keyring access target".to_owned(),
                    ));
                }
                if let Some(entry) = entry {
                    entry.validate()?;
                    if !entry.as_local().is_some_and(|(item, field)| {
                        field.is_none()
                            && item.strip_prefix("item/").is_some_and(|id| {
                                id.len() == 32 && id.bytes().all(|byte| byte.is_ascii_hexdigit())
                            })
                    }) {
                        return Err(VaultError::Protocol("invalid keyring entry".to_owned()));
                    }
                }
                if let Some(id) = pending {
                    validate_permission_id(id)?;
                }
                if pending.is_some() && action.is_some() {
                    return Err(VaultError::Protocol("invalid keyring wait".to_owned()));
                }
                if let Some(action) = action {
                    match action.as_ref() {
                        Self::Get { namespace, .. } | Self::Mutate { namespace, .. }
                            if namespace == b"factorseal/secret-service/v1" =>
                        {
                            action.validate()
                        }
                        _ => Err(VaultError::Protocol(
                            "invalid bridged keyring action".to_owned(),
                        )),
                    }
                } else {
                    Ok(())
                }
            }
            Self::Status
            | Self::ListPermissions
            | Self::ExportRevision
            | Self::ListAccessLog { .. } => Ok(()),
            Self::ListPermissionsPage { cursor, .. } => validate_permission_id(cursor),
            Self::ListVaultEntries { cursor, limit } => {
                validate_list_limit(*limit)?;
                if let Some(cursor) = cursor {
                    validate_address_cursor(cursor)?;
                }
                Ok(())
            }
            Self::ExportVaultEntry { entry } | Self::ImportVaultEntry { entry, .. } => {
                validate_transfer_entry(entry)
            }
            #[cfg(feature = "browser")]
            Self::ExportPasskeyBackup { key, cursor } => {
                crate::vault::passkey_backup::backup_key(key)?;
                if let Some(cursor) = cursor {
                    crate::vault::passkey_backup::validate_cursor(cursor)?;
                }
                Ok(())
            }
            #[cfg(feature = "browser")]
            Self::RestorePasskeyBackup { key, entry, .. } => {
                crate::vault::passkey_backup::backup_key(key)?;
                entry.validate()
            }
            Self::WaitPermissions { timeout_ms, .. } | Self::WaitPermission { timeout_ms, .. } => {
                if !(1..=MAX_PERMISSION_WAIT_MS).contains(timeout_ms) {
                    return Err(VaultError::Protocol(
                        "permission wait timeout is outside the supported range".to_owned(),
                    ));
                }
                if let Self::WaitPermission { id, .. } = self {
                    validate_permission_id(id)?;
                }
                Ok(())
            }
            Self::ApprovePermission {
                id,
                signature,
                duration_seconds,
                single_use,
            } => {
                validate_permission_id(id)?;
                if *single_use && duration_seconds.is_some() {
                    return Err(VaultError::Protocol(
                        "a single-use approval takes no duration".to_owned(),
                    ));
                }
                if signature.is_empty() || signature.len() > 16 * 1024 {
                    return Err(VaultError::Protocol(
                        "permission signature is empty or too long".to_owned(),
                    ));
                }
                if *duration_seconds == Some(0) {
                    return Err(VaultError::Protocol(
                        "permission duration must be positive".to_owned(),
                    ));
                }
                Ok(())
            }
            Self::DenyPermission { id } | Self::RevokePermission { id } => {
                validate_permission_id(id)
            }
            Self::Get { namespace, address }
            | Self::Delete { namespace, address }
            | Self::Put {
                namespace, address, ..
            } => {
                validate_namespace(namespace)?;
                address.resolve().map(|_| ())
            }
            Self::GetProject { project, address }
            | Self::PutProject {
                project, address, ..
            }
            | Self::DeleteProject { project, address }
            | Self::GetCache { project, address }
            | Self::WriteCacheFromDialog {
                project, address, ..
            }
            | Self::PutCache {
                project, address, ..
            }
            | Self::DeleteCache { project, address } => validate_project_address(project, address),
            Self::ListProjects { cursor, limit } => {
                validate_list_limit(*limit)?;
                if let Some(cursor) = cursor {
                    validate_project(cursor)?;
                }
                Ok(())
            }
            Self::ListProjectAddresses {
                project,
                cursor,
                limit,
            } => {
                validate_project(project)?;
                validate_list_limit(*limit)?;
                if let Some(cursor) = cursor {
                    validate_address_cursor(cursor)?;
                }
                Ok(())
            }
            Self::ListHistory {
                namespace,
                address,
                limit,
                ..
            } => {
                validate_namespace(namespace)?;
                validate_history_limit(*limit)?;
                address.as_ref().map_or(Ok(()), WireSecretAddress::validate)
            }
            Self::ListProjectHistory {
                project,
                address,
                limit,
                ..
            }
            | Self::ListCacheHistory {
                project,
                address,
                limit,
                ..
            } => {
                validate_history_limit(*limit)?;
                match address {
                    Some(address) => validate_project_address(project, address),
                    None => validate_project(project),
                }
            }
            Self::Mutate {
                namespace,
                mutations,
            } => {
                validate_namespace(namespace)?;
                if mutations.is_empty() || mutations.len() > MAX_MUTATIONS_PER_REQUEST {
                    return Err(VaultError::Protocol(format!(
                        "mutation request must contain between one and {MAX_MUTATIONS_PER_REQUEST} operations"
                    )));
                }
                for mutation in mutations {
                    mutation.validate()?;
                }
                Ok(())
            }
            Self::Clear { namespace } | Self::Seal { namespace } => validate_namespace(namespace),
            Self::ClearCache { project } | Self::SealCache { project } => validate_project(project),
        }
    }
}

/// One ordered change in a [`VaultAction::Mutate`] request.
#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "kebab-case", deny_unknown_fields)]
pub enum VaultMutation {
    /// Require the value at the start of the batch to match before applying any changes.
    Check {
        address: WireSecretAddress,
        expected_sha256: Option<[u8; 32]>,
    },
    Put {
        address: WireSecretAddress,
        value: WireSecret,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        evict_at: Option<u64>,
    },
    Delete {
        address: WireSecretAddress,
    },
    #[cfg(feature = "browser")]
    RemovePasskey {
        address: WireSecretAddress,
        rp_id: String,
        credential_id: [u8; 32],
    },
}

impl VaultMutation {
    pub(super) fn validate(&self) -> VaultResult<()> {
        match self {
            Self::Check { address, .. } | Self::Put { address, .. } | Self::Delete { address } => {
                address.resolve().map(|_| ())
            }
            #[cfg(feature = "browser")]
            Self::RemovePasskey { address, rp_id, .. } => {
                if !crate::passkey_validation::valid_rp_id(rp_id)
                    || address
                        .resolve()?
                        .as_local()
                        .is_none_or(|(_, field)| field.is_some())
                {
                    return Err(VaultError::Protocol("invalid passkey address".into()));
                }
                Ok(())
            }
        }
    }
}
/// Successful or failed response bound to the request ID.
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VaultResponse {
    pub(super) version: u8,
    pub(super) request_id: RequestId,
    pub result: Result<VaultResponseBody, VaultResponseError>,
    /// Local delivery bound, never trusted from or disclosed over the wire.
    #[serde(skip)]
    pub(crate) delivery_deadline: Option<std::time::Instant>,
    #[serde(skip)]
    pub(crate) delivery_cancelled: Option<std::sync::Arc<std::sync::atomic::AtomicBool>>,
}

/// Transport-independent vault client used by the keyring interface and integrations such
/// as SecretSpec. Implementations authenticate the caller through their native
/// platform transport; they never open the vault database directly.
pub trait VaultClient: Send + Sync {
    fn request(&self, request: &VaultRequest) -> VaultResult<VaultResponse>;
}

impl VaultResponse {
    /// Construct a successful response for a [`VaultClient`] implementation.
    #[must_use]
    pub const fn success(request_id: RequestId, body: VaultResponseBody) -> Self {
        Self {
            version: PROTOCOL_VERSION,
            request_id,
            result: Ok(body),
            delivery_deadline: None,
            delivery_cancelled: None,
        }
    }

    /// Construct a failed response for a [`VaultClient`] implementation.
    #[must_use]
    pub const fn failure(request_id: RequestId, error: VaultResponseError) -> Self {
        Self {
            version: PROTOCOL_VERSION,
            request_id,
            result: Err(error),
            delivery_deadline: None,
            delivery_cancelled: None,
        }
    }

    #[must_use]
    pub const fn request_id(&self) -> RequestId {
        self.request_id
    }

    pub fn decode(bytes: &[u8]) -> VaultResult<Self> {
        if bytes.len() > MAX_MESSAGE_BYTES {
            return Err(VaultError::Protocol("response is too large".to_owned()));
        }
        let response: Self = serde_json::from_slice(bytes)
            .map_err(|error| VaultError::Protocol(error.to_string()))?;
        if response.version != PROTOCOL_VERSION {
            return Err(VaultError::Protocol(
                "unsupported response version".to_owned(),
            ));
        }
        Ok(response)
    }

    pub fn encode(&self) -> VaultResult<LockedBytes> {
        self.check_delivery()?;
        let bytes = crate::security::memory::serialize_locked(self, MAX_MESSAGE_BYTES)?;
        self.check_delivery()?;
        Ok(bytes)
    }

    pub(crate) fn check_delivery(&self) -> VaultResult<()> {
        if self
            .delivery_cancelled
            .as_ref()
            .is_some_and(|signal| signal.load(std::sync::atomic::Ordering::Acquire))
        {
            return Err(VaultError::Sealed);
        }
        if self
            .delivery_deadline
            .is_some_and(|deadline| std::time::Instant::now() >= deadline)
        {
            return Err(VaultError::Sealed);
        }
        Ok(())
    }
}

/// Response data. Secret bytes are zeroized when this value is dropped.
#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "kebab-case", deny_unknown_fields)]
pub enum VaultResponseBody {
    #[cfg(feature = "browser")]
    Browser {
        reply: crate::browser::WorkerReply,
    },
    /// Only a live, unsealed vault answers this: `Status` is served behind the
    /// live-state lock, which fails closed once the lease expires or the vault
    /// seals.
    Status {
        installation_id: String,
        device_vault_id: String,
        device_key_id: String,
        hardware_backend: String,
        idle_deadline: u64,
        absolute_deadline: u64,
    },
    VaultEntries {
        entries: Vec<VaultEntryMetadata>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        next_cursor: Option<String>,
    },
    VaultEntrySecret {
        value: WireSecret,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        evict_at: Option<u64>,
    },
    VaultEntryImported {
        status: VaultEntryImportStatus,
    },
    #[cfg(feature = "browser")]
    PasskeyBackupPage {
        entries: Vec<crate::vault::PasskeyBackupEntry>,
        next_cursor: Option<String>,
    },
    Secret {
        value: Option<WireSecret>,
    },
    Stored,
    Mutated,
    Deleted {
        existed: bool,
    },
    Cleared {
        entries: usize,
    },
    Projects {
        projects: Vec<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        next_cursor: Option<String>,
    },
    ProjectAddresses {
        addresses: Vec<SecretSpecAddress>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        next_cursor: Option<String>,
    },
    /// Recorded changes, newest first. Entries never carry a value.
    History {
        entries: Vec<HistoryEntry>,
        /// Sequence number to continue below, absent on the last page.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        next_cursor: Option<u64>,
    },
    Sealed,
    ExportRevision {
        revision: Option<[u8; 32]>,
    },
    Permissions {
        revision: u64,
        permissions: Vec<Permission>,
        next_cursor: Option<String>,
    },
    PermissionChanged {
        status: PermissionChange,
    },
    PermissionWait {
        status: PermissionWaitStatus,
    },
    AccessLog {
        records: Vec<AccessRecord>,
        /// Record ID to continue below, absent on the last page.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        next_cursor: Option<u64>,
    },
}

/// Value-free coordinates for one entry in a user-facing vault document.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VaultEntryMetadata {
    /// Authorization project derived from stored system-keyring attributes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub access_project: Option<String>,
    /// Display-only title, decrypted during inventory. Never used for addressing.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
    /// Display-only personal item type, derived from encrypted content during inventory.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display_type: Option<String>,
    /// Display-only personal item username, derived from encrypted content during inventory.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display_username: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display_website: Option<String>,
    /// Last personal-item modification time, in Unix seconds, derived during inventory.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub updated_at: Option<u64>,
    /// Personal-item favorite flag, derived from encrypted content during inventory.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub favorite: bool,
    pub document_kind: DocumentKind,
    #[serde(with = "base64_bytes")]
    pub partition: Vec<u8>,
    pub address: SecretAddress,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum VaultEntryImportStatus {
    Added,
    Replaced,
    KeptExisting,
}

impl VaultEntryMetadata {
    pub(crate) fn validate_transfer(&self) -> VaultResult<()> {
        match self.document_kind {
            DocumentKind::Authorization | DocumentKind::SecretSpecProviderCache => {
                return Err(VaultError::Protocol(
                    "that document kind is not portable".to_owned(),
                ));
            }
            DocumentKind::SecretSpecProject => {
                if self.address.as_secret_spec().is_none() {
                    return Err(VaultError::Protocol(
                        "project transfer entry has a local address".to_owned(),
                    ));
                }
            }
            DocumentKind::LinuxSecretService
            | DocumentKind::NetworkManagerWifi
            | DocumentKind::LocalKeyring => {
                if self.address.as_local().is_none() {
                    return Err(VaultError::Protocol(
                        "keyring transfer entry has a project address".to_owned(),
                    ));
                }
            }
        }
        validate_namespace(&self.partition)?;
        self.address.validate()
    }
}

fn validate_transfer_entry(entry: &VaultEntryMetadata) -> VaultResult<()> {
    entry.validate_transfer()
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Permission {
    /// Actual grant target. Absent for older summaries whose target is unknown.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target: Option<Box<PermissionTarget>>,
    pub id: String,
    /// Actual backend scope, independent of caller-supplied project labels.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope: Option<DocumentKind>,
    pub operation: PermissionOperation,
    /// Transport-authenticated identity used as the grant principal.
    pub principal: PermissionPrincipal,
    /// Project and folder constrain the signed grant; these labels do not
    /// authenticate the executable principal.
    pub application: VaultApplicationContext,
    pub state: PermissionState,
}

/// Value-free target coordinates, independent of application display labels.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
pub enum PermissionTarget {
    DocumentKind,
    Namespace {
        #[serde(with = "base64_bytes")]
        namespace: Vec<u8>,
    },
    Entry {
        #[serde(with = "base64_bytes")]
        namespace: Vec<u8>,
        address: SecretAddress,
    },
    /// One entry, restricted to the requesting project and folder.
    ProjectEntry {
        #[serde(with = "base64_bytes")]
        namespace: Vec<u8>,
        address: SecretAddress,
        project: String,
        base_dir: Option<String>,
    },
    Project {
        #[serde(with = "base64_bytes")]
        namespace: Vec<u8>,
        project: String,
        base_dir: Option<String>,
    },
}

impl Permission {
    /// Whether this request can be approved for one write only (see
    /// [`VaultAction::ApprovePermission`]): the vault accepts that only for
    /// a SecretSpec write.
    #[must_use]
    pub fn allows_single_use(&self) -> bool {
        self.scope == Some(DocumentKind::SecretSpecProviderCache)
            && self.operation == PermissionOperation::Put
    }

    /// Whether an approval prompt should offer one write only as its
    /// default. Not for an expiring write: SecretSpec's cache refreshes an
    /// entry on its own each time it expires, and a single-use approval
    /// would ask again at every refresh.
    #[must_use]
    pub fn defaults_to_single_use(&self) -> bool {
        self.allows_single_use()
            && !matches!(
                self.state,
                PermissionState::Pending {
                    expiring_write: true,
                    ..
                }
            )
    }

    /// Whether this grant covers the entry, subject to its caller, operation,
    /// lifetime, and (for project grants) working-directory restrictions.
    #[must_use]
    pub fn applies_to_entry(&self, entry: &VaultEntryMetadata) -> bool {
        if self.scope != Some(entry.document_kind) {
            return false;
        }
        match self.target.as_deref() {
            Some(PermissionTarget::DocumentKind) => true,
            Some(PermissionTarget::Namespace { namespace }) => *namespace == entry.partition,
            Some(PermissionTarget::Entry { namespace, address }) => {
                *namespace == entry.partition && *address == entry.address
            }
            Some(PermissionTarget::ProjectEntry {
                namespace,
                address,
                project,
                ..
            }) => {
                *address == entry.address
                    && if entry.document_kind == DocumentKind::LinuxSecretService {
                        entry.access_project.as_deref() == Some(project.as_str())
                            && namespace == project.as_bytes()
                    } else {
                        *namespace == entry.partition
                    }
            }
            Some(PermissionTarget::Project {
                namespace, project, ..
            }) => {
                if entry.document_kind == DocumentKind::LinuxSecretService {
                    entry.access_project.as_deref() == Some(project.as_str())
                        && namespace == project.as_bytes()
                } else {
                    *namespace == entry.partition
                        && entry.address.as_secret_spec().is_some_and(|address| {
                            address
                                .project()
                                .is_none_or(|entry_project| entry_project == project)
                        })
                }
            }
            None => false,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "kebab-case", deny_unknown_fields)]
pub enum PermissionState {
    Pending {
        created_at: u64,
        expires_at: u64,
        challenge: [u8; 32],
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        awaited: bool,
        /// The request writes a value that expires, as SecretSpec's cache
        /// does when it refreshes an entry on its own.
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        expiring_write: bool,
    },
    Granted {
        granted_at: u64,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        expires_at: Option<u64>,
        /// Covers one write, and is removed when that write is authorized.
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        single_use: bool,
    },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum PermissionChange {
    Granted,
    Denied,
    Revoked,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum PermissionWaitStatus {
    Pending,
    Granted,
    Denied,
    Expired,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PermissionPrincipal {
    pub platform: CallerPlatform,
    pub user_id: String,
    pub application_id: String,
    pub executable_digest: [u8; 32],
    pub signer_id: Option<String>,
}

/// One read of a secret by another application, kept only on this device.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AccessRecord {
    /// Increases with every new record and is never reused.
    pub id: u64,
    /// Service clock of the latest read, in whole seconds since the Unix epoch.
    pub at: u64,
    /// Reads repeated less than a minute apart share one record.
    pub count: u32,
    pub outcome: AccessOutcome,
    pub requester: AccessRequester,
    pub scope: DocumentKind,
    #[serde(with = "base64_bytes")]
    pub namespace: Vec<u8>,
    /// Absent when a denied request covered a whole namespace or project.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub address: Option<SecretAddress>,
}

impl AccessRecord {
    /// Whether this record is about the given inventory entry.
    #[must_use]
    pub fn is_for(&self, entry: &VaultEntryMetadata) -> bool {
        self.scope == entry.document_kind
            && self.namespace == entry.partition
            && self.address.as_ref() == Some(&entry.address)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum AccessOutcome {
    Allowed,
    Denied,
}

/// Who asked. Every label is display text only and was bounded when recorded.
#[allow(clippy::large_enum_variant)]
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
pub enum AccessRequester {
    /// A program on this device, with the context it declared.
    Program {
        principal: PermissionPrincipal,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        application: Option<DeclaredApplication>,
    },
    /// A paired browser extension filling a website.
    Browser { origin: String },
    /// Mobile autofill filling another app.
    App { package: String },
    /// Mobile autofill filling a website.
    Website { origin: String },
}

impl From<&CallerIdentity> for PermissionPrincipal {
    fn from(identity: &CallerIdentity) -> Self {
        Self {
            platform: identity.platform(),
            user_id: identity.user_id().to_owned(),
            application_id: identity.application_id().to_owned(),
            executable_digest: *identity.executable_digest(),
            signer_id: identity.signer_id().map(str::to_owned),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum PermissionOperation {
    Get,
    Put,
    Delete,
    Clear,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VaultInteractionReference {
    pub id: String,
    pub expires_at: u64,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VaultResponseError {
    pub code: VaultResponseErrorCode,
    pub message: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub interaction: Option<VaultInteractionReference>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum VaultResponseErrorCode {
    InvalidRequest,
    AuthorizationRequired,
    Replay,
    Sealed,
    Conflict,
    Internal,
}

fn validate_identity_component(name: &str, value: &str) -> VaultResult<()> {
    if value.is_empty() || value.len() > MAX_IDENTITY_COMPONENT_BYTES {
        return Err(VaultError::Protocol(format!(
            "caller {name} is empty or too long"
        )));
    }
    Ok(())
}

fn validate_namespace(namespace: &[u8]) -> VaultResult<()> {
    if namespace.is_empty() || namespace.len() > MAX_NAMESPACE_BYTES {
        return Err(VaultError::Protocol(
            "document namespace is empty or too long".to_owned(),
        ));
    }
    Ok(())
}

fn validate_project(project: &str) -> VaultResult<()> {
    if project.is_empty() || project.len() > MAX_APPLICATION_COMPONENT_BYTES {
        return Err(VaultError::Protocol(
            "SecretSpec project is empty or too long".to_owned(),
        ));
    }
    Ok(())
}

fn validate_list_limit(limit: u16) -> VaultResult<()> {
    if !(1..=MAX_LIST_PAGE_SIZE).contains(&limit) {
        return Err(VaultError::Protocol(format!(
            "list limit must be between one and {MAX_LIST_PAGE_SIZE}"
        )));
    }
    Ok(())
}

fn validate_history_limit(limit: u16) -> VaultResult<()> {
    if !(1..=MAX_HISTORY_PAGE_SIZE).contains(&limit) {
        return Err(VaultError::Protocol(format!(
            "history limit must be between one and {MAX_HISTORY_PAGE_SIZE}"
        )));
    }
    Ok(())
}

fn validate_address_cursor(cursor: &str) -> VaultResult<()> {
    let decoded = URL_SAFE_NO_PAD
        .decode(cursor)
        .map_err(|_| VaultError::Protocol("invalid address-list cursor".to_owned()))?;
    if decoded.len() != 32 {
        return Err(VaultError::Protocol(
            "invalid address-list cursor".to_owned(),
        ));
    }
    Ok(())
}

fn validate_project_address(project: &str, address: &SecretSpecAddress) -> VaultResult<()> {
    validate_project(project)?;
    address.validate()?;
    if address
        .project()
        .is_some_and(|address_project| address_project != project)
    {
        return Err(VaultError::Protocol(
            "SecretSpec convention address belongs to a different project".to_owned(),
        ));
    }
    Ok(())
}

fn validate_permission_id(id: &str) -> VaultResult<()> {
    if id.is_empty()
        || id.len() > MAX_PERMISSION_ID_BYTES
        || !id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
    {
        return Err(VaultError::Protocol("invalid permission ID".to_owned()));
    }
    Ok(())
}

#[cfg(feature = "vault-store")]
pub(super) fn append_digest_bytes(digest: &mut Sha256, bytes: &[u8]) {
    digest.update((bytes.len() as u64).to_be_bytes());
    digest.update(bytes);
}

/// Read a complete permission revision. A concurrent change fails explicitly
/// rather than combining pages from different authorization states.
pub fn read_permission_pages(
    mut request: impl FnMut(VaultAction) -> VaultResult<VaultResponseBody>,
    after_revision: Option<u64>,
) -> VaultResult<(u64, Vec<Permission>)> {
    let mut action = after_revision.map_or(VaultAction::ListPermissions, |after_revision| {
        VaultAction::WaitPermissions {
            after_revision,
            timeout_ms: MAX_PERMISSION_WAIT_MS,
        }
    });
    let mut expected_revision = None;
    let mut cursor: Option<String> = None;
    let mut all = Vec::new();
    loop {
        let VaultResponseBody::Permissions {
            revision,
            permissions,
            next_cursor,
        } = request(action)?
        else {
            return Err(VaultError::Protocol(
                "unexpected permission-list response".to_owned(),
            ));
        };
        if expected_revision.is_some_and(|expected| expected != revision) {
            return Err(VaultError::Conflict);
        }
        expected_revision = Some(revision);
        if permissions
            .iter()
            .any(|p| cursor.as_ref().is_some_and(|old| &p.id <= old))
            || permissions.windows(2).any(|p| p[0].id >= p[1].id)
        {
            return Err(VaultError::Protocol(
                "permission page did not advance".to_owned(),
            ));
        }
        if next_cursor
            .as_ref()
            .is_some_and(|next| permissions.last().is_none_or(|p| &p.id != next))
        {
            return Err(VaultError::Protocol("invalid permission cursor".to_owned()));
        }
        all.extend(permissions);
        let Some(next) = next_cursor else {
            return Ok((revision, all));
        };
        action = VaultAction::ListPermissionsPage {
            revision,
            cursor: next.clone(),
        };
        cursor = Some(next);
    }
}

#[cfg(test)]
mod locked_secret_tests {
    use super::WireSecret;
    use base64::{Engine as _, engine::general_purpose::STANDARD};

    #[test]
    fn secret_serialization_preserves_legacy_base64_and_ownership() {
        for length in [0, 1, 2, 3, 4097] {
            let source = vec![0xfb; length];
            let secret = WireSecret::new(source.clone()).unwrap();
            let encoded = serde_json::to_vec(&secret).unwrap();
            assert_eq!(
                encoded,
                serde_json::to_vec(&STANDARD.encode(&source)).unwrap()
            );
            let decoded: WireSecret = serde_json::from_slice(&encoded).unwrap();
            assert_eq!(decoded.expose(), source);
            let address = decoded.expose().as_ptr();
            let transferred = WireSecret::from_locked(decoded.into_locked());
            assert_eq!(transferred.expose().as_ptr(), address);
            assert_eq!(format!("{transferred:?}"), "WireSecret([REDACTED])");
        }
    }

    #[test]
    fn invalid_secret_encoding_is_rejected_without_echoing_input() {
        for encoded in ["bad", "====", "AA=A", "secret!!", "AB==", "AAA"] {
            let json = serde_json::to_vec(encoded).unwrap();
            let error = serde_json::from_slice::<WireSecret>(&json).unwrap_err();
            assert!(!error.to_string().contains(encoded));
        }
        let escaped: WireSecret = serde_json::from_str(r#""\u0059Q==""#).unwrap();
        assert_eq!(escaped.expose(), b"a");
    }
}

#[cfg(test)]
mod entry_access_tests {
    use super::*;

    fn entry() -> VaultEntryMetadata {
        VaultEntryMetadata {
            access_project: None,
            display_name: None,
            display_type: None,
            display_username: None,
            display_website: None,
            updated_at: None,
            favorite: false,
            document_kind: DocumentKind::SecretSpecProviderCache,
            partition: b"demo".to_vec(),
            address: SecretAddress::secret_spec(
                SecretSpecAddress::convention("demo", "dev", "TOKEN").unwrap(),
            )
            .unwrap(),
        }
    }

    fn permission(target: Option<PermissionTarget>) -> Permission {
        Permission {
            target: target.map(Box::new),
            id: "prm_test".into(),
            scope: Some(DocumentKind::SecretSpecProviderCache),
            operation: PermissionOperation::Get,
            principal: PermissionPrincipal {
                platform: CallerPlatform::Linux,
                user_id: "uid:1000".into(),
                application_id: "test".into(),
                executable_digest: [0; 32],
                signer_id: None,
            },
            application: VaultApplicationContext::new(
                Some("untrusted-label".into()),
                None,
                None,
                None,
            )
            .unwrap(),
            state: PermissionState::Granted {
                granted_at: 1,
                expires_at: None,
                single_use: false,
            },
        }
    }

    #[test]
    fn project_entry_access_is_direct_and_matches_only_one_entry() {
        let mut entry = entry();
        let grant = permission(Some(PermissionTarget::ProjectEntry {
            namespace: b"demo".to_vec(),
            address: entry.address.clone(),
            project: "demo".into(),
            base_dir: Some("/demo".into()),
        }));
        assert!(grant.applies_to_entry(&entry));
        entry.address = SecretAddress::secret_spec(
            SecretSpecAddress::convention("demo", "dev", "OTHER").unwrap(),
        )
        .unwrap();
        assert!(!grant.applies_to_entry(&entry));
        let mut json = serde_json::to_value(&grant).unwrap();
        assert_eq!(
            serde_json::from_value::<Permission>(json.take()).unwrap(),
            grant
        );
    }

    #[test]
    fn entry_access_matches_actual_scope_namespace_and_address() {
        let mut entry = entry();
        let grant = permission(Some(PermissionTarget::Entry {
            namespace: entry.partition.clone(),
            address: entry.address.clone(),
        }));
        assert!(grant.applies_to_entry(&entry));
        entry.partition = b"another".to_vec();
        assert!(!grant.applies_to_entry(&entry));
        entry.partition = b"demo".to_vec();
        entry.address = SecretAddress::secret_spec(
            SecretSpecAddress::convention("demo", "prod", "TOKEN").unwrap(),
        )
        .unwrap();
        assert!(!grant.applies_to_entry(&entry));
        let broad = permission(Some(PermissionTarget::Namespace {
            namespace: b"demo".to_vec(),
        }));
        assert!(broad.applies_to_entry(&entry));
        entry.document_kind = DocumentKind::SecretSpecProject;
        assert!(!broad.applies_to_entry(&entry));
    }

    #[test]
    fn project_access_is_inherited_across_profiles_but_not_other_projects_or_local_addresses() {
        let grant = permission(Some(PermissionTarget::Project {
            namespace: b"demo".to_vec(),
            project: "demo".into(),
            base_dir: Some("/project".into()),
        }));
        let mut entry = entry();
        assert!(grant.applies_to_entry(&entry));
        for (project, expected) in [("demo", true), ("other", false)] {
            entry.address = SecretAddress::secret_spec(
                SecretSpecAddress::convention(project, "prod", "OTHER_KEY").unwrap(),
            )
            .unwrap();
            assert_eq!(grant.applies_to_entry(&entry), expected);
        }
        entry.address = SecretAddress::new("TOKEN", None).unwrap();
        assert!(!grant.applies_to_entry(&entry));
    }

    #[test]
    fn keyring_access_uses_inventory_project_not_labels() {
        let mut grant = permission(Some(PermissionTarget::Project {
            namespace: b"secretspec/demo".to_vec(),
            project: "secretspec/demo".into(),
            base_dir: None,
        }));
        grant.scope = Some(DocumentKind::LinuxSecretService);
        let mut entry = entry();
        entry.document_kind = DocumentKind::LinuxSecretService;
        entry.partition = b"factorseal/secret-service/v1".to_vec();
        entry.address = SecretAddress::new("item/123", None).unwrap();
        entry.display_name = Some("secretspec/demo".into());
        assert!(!grant.applies_to_entry(&entry));
        entry.access_project = Some("secretspec/demo".into());
        assert!(grant.applies_to_entry(&entry));
        entry.access_project = Some("secretspec/other".into());
        assert!(!grant.applies_to_entry(&entry));
    }

    #[test]
    fn old_permissions_remain_readable_without_guessing_entry_access() {
        let grant = permission(None);
        let json = serde_json::to_value(&grant).unwrap();
        assert!(json.get("target").is_none());
        let decoded: Permission = serde_json::from_value(json).unwrap();
        assert!(!decoded.applies_to_entry(&entry()));
        let grant = permission(Some(PermissionTarget::Entry {
            namespace: b"demo".to_vec(),
            address: entry().address,
        }));
        let decoded: Permission =
            serde_json::from_slice(&serde_json::to_vec(&grant).unwrap()).unwrap();
        assert_eq!(decoded, grant);
        assert!(decoded.applies_to_entry(&entry()));
    }
}
