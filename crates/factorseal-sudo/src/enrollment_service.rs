//! System D-Bus service that authorizes changes to PAM's interactive key pins.

use std::collections::HashMap;
use std::future::pending;
use std::io;
use std::path::Path;
use std::sync::{Mutex, MutexGuard};
use std::time::{Duration, Instant};

use nix::sys::socket::{getsockopt, sockopt::PeerCredentials};
use zbus::fdo::{self, DBusProxy};
use zbus::message::Header;
use zbus::names::OwnedUniqueName;
use zbus::{Connection, Proxy, Variant, connection};

use crate::pins::{self, DECLARATIVE_DIR, ENROLLMENT_DIR, PublicKey};
use crate::{
    ENROLLMENT_BUS_NAME, ENROLLMENT_OBJECT_PATH, EnrollmentRequest, display_fingerprint,
    key_fingerprint, verify_signature,
};

const ENROLL: &str = "dev.factorseal.sudo.enroll";
const REVOKE: &str = "dev.factorseal.sudo.revoke";
const CHALLENGE_LIFETIME: Duration = Duration::from_secs(30);
const MAX_PENDING: usize = 64;

struct Caller {
    name: OwnedUniqueName,
    uid: u32,
}

impl Caller {
    async fn lookup(bus: &Connection, header: &Header<'_>) -> fdo::Result<Self> {
        let name = header
            .sender()
            .ok_or_else(|| denied("missing system bus sender"))?
            .to_owned()
            .into();
        let caller = Self {
            uid: Self::lookup_uid(bus, &name).await?,
            name,
        };
        if matches!(caller.uid, 0 | u32::MAX) {
            return Err(denied("enrollment requires a non-root account"));
        }
        Ok(caller)
    }

    async fn lookup_uid(bus: &Connection, name: &OwnedUniqueName) -> fdo::Result<u32> {
        DBusProxy::new(bus)
            .await?
            .get_connection_unix_user(name.as_ref().into())
            .await
    }

    async fn recheck(&self, bus: &Connection) -> fdo::Result<()> {
        if Self::lookup_uid(bus, &self.name).await? != self.uid {
            return Err(denied("the enrollment caller changed"));
        }
        Ok(())
    }
}

struct Pending {
    sender: OwnedUniqueName,
    request: EnrollmentRequest,
    public_key: PublicKey,
    previous: Option<PublicKey>,
    expires: Instant,
}

#[derive(Default)]
struct Enrollment {
    pending: Mutex<HashMap<u32, Pending>>,
}

#[zbus::interface(name = "dev.factorseal.SudoEnrollment")]
impl Enrollment {
    #[zbus(out_args("managed", "fingerprint"))]
    async fn get_enrollment(
        &self,
        #[zbus(connection)] bus: &Connection,
        #[zbus(header)] header: Header<'_>,
    ) -> fdo::Result<(bool, Vec<u8>)> {
        let caller = Caller::lookup(bus, &header).await?;
        let managed = pins::read(Path::new(DECLARATIVE_DIR), caller.uid).map_err(failed)?;
        let (managed, key) = if let Some(key) = managed {
            (true, Some(key))
        } else {
            (
                false,
                pins::read(Path::new(ENROLLMENT_DIR), caller.uid).map_err(failed)?,
            )
        };
        Ok((
            managed,
            key.map_or_else(Vec::new, |key| key_fingerprint(&key).to_vec()),
        ))
    }

    async fn begin_enrollment(
        &self,
        public_key: Vec<u8>,
        #[zbus(connection)] bus: &Connection,
        #[zbus(header)] header: Header<'_>,
    ) -> fdo::Result<Vec<u8>> {
        let caller = Caller::lookup(bus, &header).await?;
        let public_key: PublicKey = public_key
            .try_into()
            .map_err(|_| fdo::Error::InvalidArgs("Invalid FactorSeal sudo key length".into()))?;
        let mut pending = self.lock()?;
        let now = Instant::now();
        pending.retain(|_, entry| entry.expires > now);
        if pending.len() >= MAX_PENDING && !pending.contains_key(&caller.uid) {
            return Err(fdo::Error::LimitsExceeded(
                "Too many pending enrollments".into(),
            ));
        }
        let previous = interactive_pin(caller.uid)?;
        let mut challenge = [0; 32];
        getrandom::fill(&mut challenge).map_err(failed)?;
        let request = EnrollmentRequest {
            uid: caller.uid,
            challenge,
            fingerprint: key_fingerprint(&public_key),
        };
        pending.insert(
            caller.uid,
            Pending {
                sender: caller.name,
                request,
                public_key,
                previous,
                expires: now + CHALLENGE_LIFETIME,
            },
        );
        Ok(challenge.to_vec())
    }

    async fn finish_enrollment(
        &self,
        challenge: Vec<u8>,
        signature: Vec<u8>,
        #[zbus(connection)] bus: &Connection,
        #[zbus(header)] header: Header<'_>,
    ) -> fdo::Result<()> {
        let caller = Caller::lookup(bus, &header).await?;
        let enrollment = self.take_pending(&caller, &challenge)?;
        verify_signature(
            &enrollment.public_key,
            &enrollment.request.payload(),
            &signature,
        )
        .map_err(|_| denied("the vault did not prove possession of this key"))?;
        let verb = if enrollment.previous.is_some() {
            "replace"
        } else {
            "enroll"
        };
        authorize(bus, &caller, ENROLL, verb, &enrollment.request.fingerprint).await?;
        caller.recheck(bus).await?;
        let pid = DBusProxy::new(bus)
            .await?
            .get_connection_unix_process_id(caller.name.as_ref().into())
            .await?;
        // Check the same endpoint PAM will use and require the enrolling process to own it.
        check_listener(caller.uid, pid, &enrollment.public_key)?;
        // Two approved requests may finish in either order. The second must
        // start over if the pin changed while its prompt was open.
        let _pending = self.lock()?;
        if interactive_pin(caller.uid)? != enrollment.previous {
            return Err(fdo::Error::Failed(
                "The sudo key changed. Start enrollment again.".into(),
            ));
        }
        pins::write(
            Path::new(ENROLLMENT_DIR),
            caller.uid,
            &enrollment.public_key,
        )
        .map_err(failed)
    }

    async fn revoke_enrollment(
        &self,
        fingerprint: Vec<u8>,
        #[zbus(connection)] bus: &Connection,
        #[zbus(header)] header: Header<'_>,
    ) -> fdo::Result<()> {
        let caller = Caller::lookup(bus, &header).await?;
        let expected: [u8; 32] = fingerprint
            .try_into()
            .map_err(|_| fdo::Error::InvalidArgs("Invalid sudo key fingerprint".into()))?;
        pins::check_revocation(caller.uid, &expected).map_err(failed)?;
        authorize(bus, &caller, REVOKE, "remove", &expected).await?;
        caller.recheck(bus).await?;
        let mut pending = self.lock()?;
        pins::revoke(caller.uid, &expected).map_err(failed)?;
        pending.remove(&caller.uid);
        Ok(())
    }
}

fn check_listener(uid: u32, pid: u32, key: &PublicKey) -> fdo::Result<()> {
    // Close without sending a request so Desktop never prompts for this probe.
    let stream = crate::connect_desktop(uid, key).map_err(|_| {
        fdo::Error::Failed(
            "Sudo approvals are unavailable. Unlock the vault in Desktop and retry.".into(),
        )
    })?;
    let peer = getsockopt(&stream, PeerCredentials).map_err(failed)?;
    if u32::try_from(peer.pid()) != Ok(pid) {
        return Err(denied(
            "the enrolling Desktop does not own the sudo approval socket",
        ));
    }
    Ok(())
}

impl Enrollment {
    fn lock(&self) -> fdo::Result<MutexGuard<'_, HashMap<u32, Pending>>> {
        self.pending
            .lock()
            .map_err(|_| fdo::Error::Failed("Enrollment state unavailable".into()))
    }

    fn take_pending(&self, caller: &Caller, challenge: &[u8]) -> fdo::Result<Pending> {
        let mut pending = self.lock()?;
        if pending.get(&caller.uid).is_some_and(|entry| {
            entry.sender == caller.name
                && entry.request.challenge == challenge
                && entry.expires > Instant::now()
        }) && let Some(entry) = pending.remove(&caller.uid)
        {
            return Ok(entry);
        }
        Err(denied("no matching enrollment challenge"))
    }
}

fn interactive_pin(uid: u32) -> fdo::Result<Option<PublicKey>> {
    if pins::read(Path::new(DECLARATIVE_DIR), uid)
        .map_err(failed)?
        .is_some()
    {
        return Err(denied(
            "sudo enrollment for this account is managed by the system configuration",
        ));
    }
    pins::read(Path::new(ENROLLMENT_DIR), uid).map_err(failed)
}

async fn authorize(
    bus: &Connection,
    caller: &Caller,
    action: &str,
    verb: &str,
    fingerprint: &[u8; 32],
) -> fdo::Result<()> {
    let proxy = Proxy::new(
        bus,
        "org.freedesktop.PolicyKit1",
        "/org/freedesktop/PolicyKit1/Authority",
        "org.freedesktop.PolicyKit1.Authority",
    )
    .await?;
    let subject = (
        "system-bus-name",
        HashMap::from([("name", Variant::from(caller.name.as_str()))]),
    );
    let fingerprint = display_fingerprint(fingerprint);
    let message = format!(
        "Authenticate to {verb} the FactorSeal sudo key for UID {}. Verify the key fingerprint. {fingerprint}",
        caller.uid
    );
    let details = HashMap::from([("polkit.message", message)]);
    let (authorized, _, _): (bool, bool, HashMap<String, String>) = proxy
        .call("CheckAuthorization", &(subject, action, details, 1_u32, ""))
        .await?;
    if !authorized {
        return Err(denied(
            "Administrator authorization is required to change sudo approvals.",
        ));
    }
    Ok(())
}

fn denied(message: &str) -> fdo::Error {
    fdo::Error::AccessDenied(message.into())
}

#[allow(clippy::needless_pass_by_value)]
fn failed(error: impl std::fmt::Display) -> fdo::Error {
    fdo::Error::Failed(error.to_string())
}

pub fn run() -> Result<(), Box<dyn std::error::Error>> {
    if !nix::unistd::geteuid().is_root() {
        return Err(io::Error::other("FactorSeal sudo enrollment must run as root").into());
    }
    zbus::block_on(async {
        let _bus = connection::Builder::system()
            .method_timeout(Duration::from_mins(2))
            .serve_at(ENROLLMENT_OBJECT_PATH, Enrollment::default())
            .name(ENROLLMENT_BUS_NAME)
            .build()
            .await?;
        pending::<zbus::Result<()>>().await
    })?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn caller(name: &str, uid: u32) -> Caller {
        Caller {
            name: name.to_owned().try_into().unwrap(),
            uid,
        }
    }

    #[test]
    fn enrollment_requires_the_callers_live_approval_listener() {
        let uid = crate::current_uid();
        let pid = std::process::id();
        let mut key = [0; crate::PUBLIC_KEY_BYTES];
        getrandom::fill(&mut key).unwrap();
        assert!(check_listener(uid, pid, &key).is_err());
        let listener = crate::listen(&key).unwrap();
        assert!(check_listener(uid, 0, &key).is_err());
        check_listener(uid, pid, &key).unwrap();
        drop(listener);
        assert!(check_listener(uid, pid, &key).is_err());
    }

    #[test]
    fn challenge_is_single_use_and_bound_to_its_uid_and_bus_sender() {
        let service = Enrollment::default();
        let origin = caller(":1.2", 1000);
        let request = EnrollmentRequest {
            uid: origin.uid,
            challenge: [1; 32],
            fingerprint: [2; 32],
        };
        service.lock().unwrap().insert(
            origin.uid,
            Pending {
                sender: origin.name.clone(),
                request: request.clone(),
                public_key: [3; crate::PUBLIC_KEY_BYTES],
                previous: None,
                expires: Instant::now() + CHALLENGE_LIFETIME,
            },
        );
        assert!(
            service
                .take_pending(&caller(":1.3", 1000), &request.challenge)
                .is_err()
        );
        assert!(
            service
                .take_pending(&caller(":1.2", 1001), &request.challenge)
                .is_err()
        );
        assert!(service.take_pending(&origin, &[0; 32]).is_err());
        assert_eq!(
            service
                .take_pending(&origin, &request.challenge)
                .unwrap()
                .request,
            request
        );
        assert!(service.take_pending(&origin, &request.challenge).is_err());
    }
}
