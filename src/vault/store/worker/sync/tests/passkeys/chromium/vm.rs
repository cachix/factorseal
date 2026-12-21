//! Two NixOS guests. Only pairing data, public RP records and test barriers
//! use the shared directory. Each vault is local to its guest.
use super::{
    ACCOUNT, Desktop, Device, Duration, Instant, ORIGIN, PASSWORD, Path, PersonalSecret, Profile,
    Vault,
};
use crate::desktop_worker::sync::network::{Action, Manager};
use crate::vault::{UnsealFactor, UnsealLeasePolicy, VaultService};
use std::{fs, sync::Arc, thread};

fn wait<T>(description: &str, mut check: impl FnMut() -> Option<T>) -> T {
    let start = Instant::now();
    loop {
        if let Some(value) = check() {
            return value;
        }
        assert!(
            start.elapsed() < Duration::from_mins(6),
            "waiting for {description}"
        );
        thread::sleep(Duration::from_millis(500));
    }
}

fn publish(site: &Path, name: &str, bytes: impl AsRef<[u8]>) {
    let tmp = site.join(format!("{name}.tmp"));
    fs::write(&tmp, bytes).unwrap();
    fs::rename(tmp, site.join(name)).unwrap();
}

fn receive(site: &Path, name: &str) -> String {
    wait(name, || fs::read_to_string(site.join(name)).ok())
}

fn pair(device: &Device, network: &Manager, site: &Path, sender: bool) -> String {
    let (own, peer) = if sender {
        ("sender", "receiver")
    } else {
        ("receiver", "sender")
    };
    let address = wait("network interface", || {
        let address = network.test_address();
        let ready = address.ip_addrs().any(|ip| !ip.ip().is_loopback());
        ready.then_some(address)
    });
    publish(site, own, serde_json::to_vec(&address).unwrap());
    network.add_test_peer(serde_json::from_str(&receive(site, peer)).unwrap());
    let service = device.service();
    if sender {
        let mut login = PersonalSecret::login("Example".into(), ORIGIN, ACCOUNT);
        login.set_password("existing password");
        device.put(&login);
        network.action(Action::Invite("Sender".into())).unwrap();
        let pairing = service.personal_sync_pairing_status().unwrap();
        let ticket = pairing.invitation.unwrap().ticket().unwrap();
        publish(site, "ticket", ticket.as_bytes());
        let request = wait("pairing request", || {
            service.personal_sync_pairing_status().unwrap().request
        });
        assert_eq!(request.verification_code().unwrap(), receive(site, "code"));
        publish(site, "verified", []);
        wait("peer approval", || {
            network.action(Action::Approve(request.id().unwrap())).ok()
        });
        publish(site, "login", &login.id);
        receive(site, "paired");
        login.id.clone()
    } else {
        network
            .action(Action::Join {
                ticket: receive(site, "ticket").into(),
                name: "Receiver".into(),
            })
            .unwrap();
        let request = service
            .personal_sync_pairing_status()
            .unwrap()
            .request
            .unwrap();
        publish(site, "code", request.verification_code().unwrap());
        receive(site, "verified");
        network
            .action(Action::ApproveJoin(request.id().unwrap()))
            .unwrap();
        let id = receive(site, "login");
        wait("enrolled login", || device.read(&id).unwrap());
        publish(site, "paired", []);
        id
    }
}

#[test]
#[ignore = "run with scripts/test-passkey-vms.sh in two disposable guests"]
fn passkey_peer() {
    let sender = match std::env::var("FACTORSEAL_VM_ROLE").unwrap().as_str() {
        "sender" => true,
        "receiver" => false,
        _ => panic!("unexpected guest"),
    };
    let site = Path::new("/tmp/shared/site");
    let mut device =
        Device::with_vault(|root| Vault::create(root, UnsealFactor::Password(PASSWORD), false));
    let root = device.dir.path().join("vault");
    // The test drives browser approvals on a separate service. Its activity
    // cannot renew the sync service's lease while the other guest is working.
    let lease = UnsealLeasePolicy {
        idle_timeout: Duration::from_mins(20),
        ..UnsealLeasePolicy::default()
    };
    let service = VaultService::new(device.store.clone(), 10, lease).unwrap();
    let network = Manager::open(
        &root.join("personal-sync"),
        Arc::new(move |command| command.execute(&service).map_err(|error| error.to_string())),
    )
    .unwrap();
    network.action(Action::Refresh).unwrap();
    let id = pair(&device, &network, site, sender);
    let profile = Profile::new(&device);
    let unseal = |path: &Path| Vault::unseal(path, UnsealFactor::Password(PASSWORD));
    if sender {
        profile.run(&device, site, "register", unseal);
        assert_eq!(
            device
                .read(&id)
                .unwrap()
                .unwrap()
                .website_passkeys()
                .count(),
            3
        );
        publish(site, "registered", []);
        wait("synced removal", || {
            device
                .read(&id)
                .unwrap()
                .filter(|item| item.website_passkeys().count() == 2)
        });
        publish(site, "received", []);
    } else {
        receive(site, "registered");
        let login = wait("three synced credentials", || {
            device
                .read(&id)
                .unwrap()
                .filter(|item| item.website_passkeys().count() == 3)
        });
        profile.run(&device, site, "synced", unseal);
        let (_, removed, _) = login.website_passkeys().next().unwrap();
        Desktop::new(&device).remove(&login, removed);
        receive(site, "received");
    }
    drop(network);
    device.store.seal();
    device.store = crate::vault::VaultStore::open(&root, unseal(&root).unwrap()).unwrap();
    let login = device.read(&id).unwrap().unwrap();
    assert_eq!(login.website_passkeys().count(), 2);
    assert_eq!(
        login.sections[0].fields[1].text(),
        Some("existing password")
    );
    profile.run(&device, site, "removed", unseal);
}
