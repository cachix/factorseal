//! Exercise the packaged extension and native host. Only the Desktop UI decisions
//! and the delivery of encrypted sync packets are driven by this test.
use super::{Device, PERSONAL_SECRET_NAMESPACE, PersonalSecret, Vault, VaultService, pair, send};
use crate::browser::{
    WorkerAction, WorkerReply, desktop::Hub, registration::CHROMIUM_ID, transport,
};
use crate::transfer::import_plan::PreparedImport;
use crate::vault::{
    CallerIdentity, CallerPlatform, GrantPermission, UnsealedVault, VaultAction, VaultClient,
    VaultMutation, VaultRequest, VaultResponse, VaultResponseBody, VaultResult, WireSecretAddress,
    decrypt_vault_archive, encrypt_vault_archive, read_vault_archive,
};
use sha2::{Digest as _, Sha256};
use std::path::Path;
use std::process::Command;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const PASSWORD: &[u8] = b"opal nebula lantern saffron velocity";
const ACCOUNT: &str = "alice@example.test";
const ORIGIN: &str = "https://login.example.test";

#[cfg(all(feature = "hardware", feature = "personal-sync-network"))]
mod vm;

#[test]
#[ignore = "requires Chromium, the native host and browser test dependencies"]
fn chromium_passkey_lifecycle() {
    lifecycle(Device::new, Vault::unseal_for_test);
}

#[cfg(feature = "hardware")]
#[test]
#[ignore = "requires the Chromium fixture and a physical TPM, uses disposable vaults"]
fn physical_tpm_chromium_passkey_lifecycle() {
    fn factor() -> crate::vault::UnsealFactor<'static> {
        crate::vault::UnsealFactor::Password(PASSWORD)
    }
    lifecycle(
        || Device::with_vault(|root| Vault::create(root, factor(), false)),
        |root| Vault::unseal(root, factor()),
    );
}

fn lifecycle(create: impl Fn() -> Device, unseal: fn(&Path) -> VaultResult<UnsealedVault>) {
    let site = tempfile::tempdir().unwrap();
    let mut a = create();
    let b = create();
    let mut login = PersonalSecret::login("Example".into(), ORIGIN, ACCOUNT);
    login.set_password("existing password");
    a.put(&login);
    let membership = pair(&a, &b);

    let profile = Profile::new(&a);
    profile.run(&a, site.path(), "register", unseal);
    let original = a.read(&login.id).unwrap().unwrap();
    assert_eq!(original.website_passkeys().count(), 3);
    let (_, removed, _) = original.website_passkeys().next().unwrap();
    send(&a, &b, &membership);
    Profile::new(&b).run(&b, site.path(), "synced", unseal);

    let source = Desktop::new(&b);
    let archive = read_vault_archive(&source, 10).unwrap();
    let encrypted = encrypt_vault_archive(&archive, PASSWORD).unwrap();
    let restored = create();
    let destination = Desktop::new(&restored);
    for replace in [false, true] {
        let archive = decrypt_vault_archive(&encrypted, PASSWORD).unwrap();
        PreparedImport::archive(archive, 10)
            .unwrap()
            .commit(&destination, replace)
            .unwrap();
    }
    Profile::new(&restored).run(&restored, site.path(), "restored", unseal);

    source.remove(&original, removed);
    send(&b, &a, &membership);
    a.store.seal();
    let root = a.dir.path().join("vault");
    a.store = crate::vault::VaultStore::open(&root, unseal(&root).unwrap()).unwrap();
    let updated = a.read(&login.id).unwrap().unwrap();
    assert_eq!(updated.website_passkeys().count(), 2);
    assert_eq!(
        updated.sections[0].fields[1].text(),
        Some("existing password")
    );
    profile.run(&a, site.path(), "removed", unseal);
}

struct Desktop {
    service: VaultService,
    manager: CallerIdentity,
}

impl VaultClient for Desktop {
    fn request(&self, request: &VaultRequest) -> VaultResult<VaultResponse> {
        let request = VaultRequest::decode(&request.encode()?)?;
        VaultResponse::decode(&self.service.handle(&self.manager, request, 10).encode()?)
    }
}

impl Desktop {
    fn new(device: &Device) -> Self {
        let service = device.service();
        let manager = CallerIdentity::new(
            CallerPlatform::Linux,
            "uid:1000",
            "test desktop",
            [7; 32],
            None,
        )
        .unwrap();
        service.authorize_permission_manager(&manager, 10).unwrap();
        Self { service, manager }
    }

    fn remove(&self, login: &PersonalSecret, credential_id: [u8; 32]) {
        self.service
            .authorize_namespace(
                &self.manager,
                PERSONAL_SECRET_NAMESPACE,
                [GrantPermission::Get, GrantPermission::Put],
                None,
                10,
            )
            .unwrap();
        let request = VaultRequest::new(VaultAction::Mutate {
            namespace: PERSONAL_SECRET_NAMESPACE.to_vec(),
            mutations: vec![
                VaultMutation::Check {
                    address: WireSecretAddress::new(login.id.clone(), None),
                    expected_sha256: Some(Sha256::digest(login.encode().unwrap()).into()),
                },
                VaultMutation::RemovePasskey {
                    address: WireSecretAddress::new(login.id.clone(), None),
                    rp_id: "example.test".into(),
                    credential_id,
                },
            ],
        })
        .unwrap();
        assert!(matches!(
            self.request(&request).unwrap().result.unwrap(),
            VaultResponseBody::Mutated
        ));
    }

    fn browser(&self, action: WorkerAction) -> WorkerReply {
        let request = VaultRequest::new(VaultAction::Browser { action }).unwrap();
        let VaultResponseBody::Browser { reply } = self.request(&request).unwrap().result.unwrap()
        else {
            panic!("unexpected browser reply");
        };
        reply
    }

    fn drive(&self, hub: &Mutex<Hub>, origin: &str, unseal: impl Fn() -> UnsealedVault) {
        let work = hub.lock().unwrap().take_work();
        for job in work {
            let reply = self.browser(job.action.clone());
            hub.lock().unwrap().complete(&job, Ok(reply));
        }
        let mut state = hub.lock().unwrap();
        let Some(prompt) = state.prompt().filter(|p| p.state == "awaiting_approval") else {
            return;
        };
        let session = &prompt.session;
        let generation = prompt.generation;
        let Some(passkey) = prompt.passkey else {
            assert_eq!(prompt.site, "Pair browser profile");
            state.approve(session, generation, None);
            return;
        };
        assert_eq!(prompt.site, origin);
        assert_eq!(passkey.rp_id, "example.test");
        // As in Desktop, allow browser polls while the worker persists a
        // change. Holding the hub lock here can exhaust the IPC read budget.
        let index = match passkey.registration_account.as_deref() {
            Some("deny") => return state.deny(session),
            Some("seal") => {
                drop(state);
                self.service.seal().unwrap();
                return hub.lock().unwrap().snapshot(false);
            }
            Some("revoke") => {
                let key = prompt.key;
                drop(state);
                let reply = self.browser(WorkerAction::Revoke { key: key.clone() });
                assert!(matches!(reply, WorkerReply::Done));
                return hub.lock().unwrap().revoked(&key);
            }
            Some("native") => {
                assert!(state.use_native_passkey(session, generation));
                return;
            }
            Some("pending") => return,
            Some(account) => {
                assert_eq!(account, ACCOUNT);
                None
            }
            None => {
                assert_eq!(passkey.accounts[0].account, ACCOUNT);
                Some(0)
            }
        };
        let approval = state
            .begin_passkey_verification(session, generation, index, passkey.p384_required)
            .unwrap();
        drop(state);
        let proof = unseal().sign_passkey_approval(&approval).unwrap();
        hub.lock().unwrap().complete_passkey_verification(
            session,
            generation,
            approval,
            Some(proof),
        );
    }
}

struct Profile {
    hub: Arc<Mutex<Hub>>,
}

impl Profile {
    fn new(device: &Device) -> Self {
        let bridge = std::env::current_exe()
            .unwrap()
            .parent()
            .unwrap()
            .parent()
            .unwrap()
            .join("factorseal-browser");
        let root = device.dir.path().join("vault");
        assert!(
            Command::new(&bridge)
                .env("XDG_CONFIG_HOME", device.dir.path())
                .args(["--install", "chromium", "--root"])
                .arg(&root)
                .status()
                .unwrap()
                .success()
        );
        let hub = Hub::shared();
        hub.lock().unwrap().snapshot(true);
        let server = Arc::downgrade(&hub);
        let endpoint = transport::endpoint(&root);
        std::thread::spawn(move || {
            transport::serve(&root, &bridge, &|request| {
                let Some(server) = server.upgrade() else {
                    return crate::browser::Response::finished("unavailable");
                };
                server.lock().unwrap().handle(request)
            })
            .unwrap();
        });
        let start = Instant::now();
        while !endpoint.exists() {
            assert!(
                start.elapsed() < Duration::from_secs(15),
                "browser socket did not start"
            );
            std::thread::sleep(Duration::from_millis(25));
        }
        Self { hub }
    }

    fn run(
        &self,
        device: &Device,
        site: &Path,
        phase: &str,
        unseal: fn(&Path) -> VaultResult<UnsealedVault>,
    ) {
        let desktop = Desktop::new(device);
        let root = device.dir.path().join("vault");
        let origin = if phase == "synced" {
            "https://accounts.example.test"
        } else {
            ORIGIN
        };
        let mut node = Command::new("node")
            .arg("extensions/browser/tests/passkeys.mjs")
            .arg(phase)
            .arg(site)
            .arg(CHROMIUM_ID)
            .arg(origin)
            .arg(ORIGIN)
            .env("XDG_CONFIG_HOME", device.dir.path())
            .env(
                "FACTORSEAL_DESKTOP_IDENTITY",
                std::env::current_exe().unwrap(),
            )
            .env(
                "FACTORSEAL_DESKTOP_EXECUTABLE",
                device.dir.path().join("no-launch"),
            )
            .spawn()
            .unwrap();
        let timeout = if std::env::var_os("FACTORSEAL_VM_ROLE").is_some() {
            Duration::from_mins(5)
        } else {
            Duration::from_secs(90)
        };
        let start = Instant::now();
        loop {
            if let Some(status) = node.try_wait().unwrap() {
                assert!(status.success(), "Chromium phase {phase} failed");
                break;
            }
            if start.elapsed() > timeout {
                let _ = node.kill();
                let _ = node.wait();
                panic!("Chromium phase {phase} timed out");
            }
            desktop.drive(&self.hub, origin, || unseal(&root).unwrap());
            std::thread::sleep(Duration::from_millis(25));
        }
    }
}
