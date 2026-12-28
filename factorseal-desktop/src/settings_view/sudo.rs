use std::sync::Arc;
#[cfg(target_os = "linux")]
use std::time::Duration;

use factorseal::VaultMetadata;
#[cfg(target_os = "macos")]
use factorseal::sudo::macos::{Status, revoke};
#[cfg(target_os = "linux")]
use factorseal::sudo::{
    ENROLLMENT_BUS_NAME, ENROLLMENT_OBJECT_PATH, EnrollmentRequest, current_uid,
};
use factorseal::sudo::{display_fingerprint, key_fingerprint};
use gpui::{Context, Div, div, prelude::*};
use gpui_component::{ActiveTheme as _, Disableable as _, StyledExt as _, h_flex, v_flex};
#[cfg(target_os = "linux")]
use zbus::{Connection, Proxy, connection, fdo::DBusProxy};

use super::SettingsView;
use crate::app::{RuntimeGlobal, sudo};
use crate::appearance::TypeScale as _;
use crate::controls::button;
use crate::runtime::DesktopRuntime;

const LISTENER_UNAVAILABLE: &str =
    "Sudo approvals are unavailable for this vault. Lock and unlock the vault to retry.";
#[cfg(target_os = "linux")]
const SERVICE_UNAVAILABLE: &str =
    "The FactorSeal sudo enrollment service isn’t running. Ask an administrator to check it.";
#[cfg(target_os = "linux")]
const STATUS_FAILED: &str =
    "Couldn’t check sudo enrollment. Try again or ask an administrator to check the service.";

#[derive(Default)]
pub(super) struct Enrollment {
    status: Option<Status>,
    busy: bool,
    error: Option<String>,
}

#[cfg(target_os = "linux")]
enum Status {
    Disabled,
    ManagedWithoutKey,
    Managed([u8; 32]),
    Enrolled([u8; 32]),
    Unenrolled,
}

#[cfg(target_os = "linux")]
fn service_missing(error: &anyhow::Error) -> bool {
    matches!(
        error.downcast_ref::<zbus::fdo::Error>(),
        Some(zbus::fdo::Error::NameHasNoOwner(_))
    )
}

impl Enrollment {
    fn revocable(&self) -> Option<[u8; 32]> {
        match self.status {
            Some(Status::Enrolled(pin)) => Some(pin),
            _ => None,
        }
    }

    fn system_status(
        &self,
        fingerprint: Option<[u8; 32]>,
        unavailable: bool,
    ) -> Option<&'static str> {
        Some(match self.status.as_ref()? {
            #[cfg(target_os = "macos")]
            Status::MissingPackage => {
                "Install the FactorSeal macOS package to enable sudo approvals."
            }
            #[cfg(target_os = "macos")]
            Status::CustomPolicy => {
                "The system has a custom sudo policy. Ask an administrator to review /etc/pam.d/sudo_local."
            }
            #[cfg(target_os = "linux")]
            Status::Disabled => "Sudo approvals are disabled by the system configuration.",
            #[cfg(target_os = "linux")]
            Status::ManagedWithoutKey => {
                "Sudo keys are managed by the system. No key is configured for this account."
            }
            Status::Managed(pin) if fingerprint.as_ref() == Some(pin) && unavailable => {
                LISTENER_UNAVAILABLE
            }
            Status::Managed(pin) if fingerprint.as_ref() == Some(pin) => {
                "Enabled by the system configuration."
            }
            Status::Managed(_) => "The system configuration manages the sudo key for this account.",
            Status::Enrolled(_) | Status::Unenrolled => return None,
        })
    }

    fn finish_revocation(&mut self, result: Result<bool, String>, status: anyhow::Result<Status>) {
        self.finish_load(status);
        let warning = match result {
            Ok(true) => return,
            Ok(false) => {
                "Sudo approvals were disabled. Run sudo -K to clear cached credentials.".to_owned()
            }
            Err(error) => error,
        };
        self.error = Some(match self.error.take() {
            Some(refresh) => format!("{warning} {refresh}"),
            None => warning,
        });
    }

    fn finish_load(&mut self, result: anyhow::Result<Status>) {
        self.busy = false;
        match result {
            Ok(status) => {
                self.status = Some(status);
                self.error = None;
            }
            Err(error) => {
                // A failed refresh must not offer enrollment based on a stale key.
                self.status = None;
                #[cfg(target_os = "linux")]
                let message = if service_missing(&error) {
                    SERVICE_UNAVAILABLE.to_owned()
                } else {
                    STATUS_FAILED.to_owned()
                };
                #[cfg(target_os = "macos")]
                let message = format!("Could not check the macOS sudo configuration. {error}");
                self.error = Some(message);
            }
        }
    }
}

impl SettingsView {
    pub(super) fn load_sudo_enrollment(&mut self, cx: &mut Context<Self>) {
        if self.sudo.busy {
            return;
        }
        self.sudo.busy = true;
        self.sudo.status = None;
        self.sudo.error = None;
        cx.notify();
        cx.spawn(async move |view, cx| {
            let result = smol::unblock(read_status).await;
            let _ = view.update(cx, |view, cx| {
                view.sudo.finish_load(result);
                cx.notify();
            });
        })
        .detach();
    }

    pub(crate) fn sudo_enrollment_view(
        &self,
        metadata: Option<&VaultMetadata>,
        unlocked: bool,
        cx: &mut Context<Self>,
    ) -> Div {
        let mut section = v_flex()
            .gap_2()
            .pt_3()
            .child(div().text_body().font_semibold().child("Sudo approvals"));
        if self.sudo.status.is_none() {
            let Some(error) = &self.sudo.error else {
                return section.child(Self::note("Checking sudo enrollment…", cx));
            };
            return section.child(Self::note(error.clone(), cx)).child(
                h_flex().child(
                    button("retry-sudo-status")
                        .label("Try again")
                        .on_click(cx.listener(|view, _, _, cx| view.load_sudo_enrollment(cx))),
                ),
            );
        }
        let key = metadata.map(VaultMetadata::public_signing_key);
        let fingerprint = key.map(key_fingerprint);
        section = section.when_some(self.sudo.error.as_ref(), |section, error| {
            section.child(div().text_color(cx.theme().danger).child(error.clone()))
        });
        let unavailable = unlocked
            && fingerprint
                .as_ref()
                .is_some_and(|pin| !sudo::listening(pin, cx));
        if let Some(message) = self.sudo.system_status(fingerprint, unavailable) {
            return section.child(Self::note(message, cx));
        }
        if let Some(pin) = self.sudo.revocable() {
            let current = fingerprint == Some(pin);
            section = section.child(self.revoke_controls(pin, current, cx));
            if current && !unavailable {
                return section;
            }
        }
        if unavailable {
            return section.child(
                div()
                    .text_color(cx.theme().danger)
                    .child(LISTENER_UNAVAILABLE),
            );
        }
        let active = self.sudo.revocable().is_some();
        let label = if active {
            "Replace sudo key"
        } else {
            "Enable sudo approvals"
        };
        if let Some(key) = key.filter(|_| unlocked) {
            let public_key = key.to_vec();
            section = section
                .child(Self::note(
                    if active {
                        "To replace the key, verify this vault’s fingerprint in the administrator prompt."
                    } else {
                        "Verify this vault’s fingerprint in the administrator prompt to enable sudo approvals."
                    },
                    cx,
                ))
                .child(div().text_body().child(display_fingerprint(&key_fingerprint(key))))
                .child(h_flex().child(
                    button("enroll-sudo")
                        .label(if self.sudo.busy { "Working…" } else { label })
                        .disabled(self.sudo.busy)
                        .on_click(cx.listener(move |view, _, _, cx| {
                            view.enroll_sudo(public_key.clone(), cx);
                        })),
                ));
        } else {
            section = section.child(Self::note("Unlock the vault in Desktop to enroll it.", cx));
        }
        section
    }

    fn revoke_controls(&self, pin: [u8; 32], current: bool, cx: &mut Context<Self>) -> Div {
        let message = if current {
            "Enabled for this vault."
        } else {
            "Another vault key is enrolled."
        };
        v_flex()
            .gap_2()
            .child(Self::note(message, cx))
            .child(div().text_body().child(display_fingerprint(&pin)))
            .child(Self::note(
                "Disabling removes this key and clears cached sudo credentials for this account. Verify the fingerprint in the administrator prompt.",
                cx,
            ))
            .child(h_flex().child(
                button("revoke-sudo")
                    .label("Disable sudo approvals")
                    .disabled(self.sudo.busy)
                    .on_click(cx.listener(move |view, _, _, cx| view.revoke_sudo(pin, cx))),
            ))
    }

    fn revoke_sudo(&mut self, pin: [u8; 32], cx: &mut Context<Self>) {
        if self.sudo.busy || self.sudo.revocable() != Some(pin) {
            return;
        }
        self.sudo.busy = true;
        self.sudo.error = None;
        cx.notify();
        cx.spawn(async move |view, cx| {
            let (result, status) = smol::unblock(move || {
                let result = revoke(pin).map(|()| clear_cached_sudo());
                (result, read_status())
            })
            .await;
            if result.is_ok() {
                cx.update(|cx| sudo::revoked(&pin, cx));
            }
            let _ = view.update(cx, |view, cx| {
                view.sudo.finish_revocation(result, status);
                cx.notify();
            });
        })
        .detach();
    }

    fn enroll_sudo(&mut self, public_key: Vec<u8>, cx: &mut Context<Self>) {
        if self.sudo.busy || self.sudo.status.is_none() {
            return;
        }
        if !sudo::listening(&key_fingerprint(&public_key), cx) {
            self.sudo.error = Some(LISTENER_UNAVAILABLE.into());
            cx.notify();
            return;
        }
        let runtime = Arc::clone(&cx.global::<RuntimeGlobal>().0);
        self.sudo.busy = true;
        self.sudo.error = None;
        cx.notify();
        cx.spawn(async move |view, cx| {
            let result = smol::unblock(move || enroll(&runtime, &public_key)).await;
            let _ = view.update(cx, |view, cx| {
                view.sudo.busy = false;
                match result {
                    Ok(fingerprint) => view.sudo.status = Some(Status::Enrolled(fingerprint)),
                    Err(error) => view.sudo.error = Some(error),
                }
                cx.notify();
            });
        })
        .detach();
    }
}

// Run as the Desktop user. A sudo timestamp can otherwise skip PAM entirely.
fn clear_cached_sudo() -> bool {
    let sudo =
        if cfg!(target_os = "linux") && std::path::Path::new("/run/wrappers/bin/sudo").exists() {
            "/run/wrappers/bin/sudo"
        } else {
            "/usr/bin/sudo"
        };
    std::process::Command::new(sudo)
        .arg("-K")
        .output()
        .is_ok_and(|output| output.status.success())
}

#[cfg(target_os = "linux")]
fn revoke(expected: [u8; 32]) -> Result<(), String> {
    zbus::block_on(async {
        let bus = system_bus(Duration::from_secs(125))
            .await
            .map_err(|error| error.to_string())?;
        let proxy = enrollment_proxy(&bus)
            .await
            .map_err(|error| error.to_string())?;
        proxy
            .call::<_, _, ()>("RevokeEnrollment", &(expected.as_slice(),))
            .await
            .map_err(enrollment_error)
    })
}

#[cfg(target_os = "linux")]
fn read_status() -> anyhow::Result<Status> {
    // The launcher hint only affects presentation. PAM decides independently
    // which keys are active, and the system service authorizes every change.
    let mode = std::env::var("FACTORSEAL_SUDO_MODE").ok();
    status_for_mode(
        mode.as_deref(),
        factorseal::sudo::managed_fingerprint,
        interactive_status,
    )
}

#[cfg(target_os = "linux")]
fn status_for_mode(
    mode: Option<&str>,
    managed: impl FnOnce() -> std::io::Result<Option<[u8; 32]>>,
    interactive: impl FnOnce() -> anyhow::Result<Status>,
) -> anyhow::Result<Status> {
    match mode {
        Some("disabled") => Ok(Status::Disabled),
        Some("managed") => Ok(managed()?.map_or(Status::ManagedWithoutKey, Status::Managed)),
        Some("interactive") => interactive(),
        // Standalone installations may install only a readable managed key.
        _ => match interactive() {
            Err(error) if service_missing(&error) => managed()?.map(Status::Managed).ok_or(error),
            result => result,
        },
    }
}

#[cfg(target_os = "linux")]
fn interactive_status() -> anyhow::Result<Status> {
    zbus::block_on(async {
        let bus = system_bus(Duration::from_secs(5)).await?;
        let proxy = enrollment_proxy(&bus).await?;
        let (managed, fingerprint): (bool, Vec<u8>) = proxy.call("GetEnrollment", &()).await?;
        Ok(match (managed, fingerprint.as_slice()) {
            (false, []) => Status::Unenrolled,
            (false, fingerprint) => Status::Enrolled(fingerprint.try_into()?),
            (true, fingerprint) => Status::Managed(fingerprint.try_into()?),
        })
    })
}

#[cfg(target_os = "linux")]
fn enroll(runtime: &DesktopRuntime, public_key: &[u8]) -> Result<[u8; 32], String> {
    zbus::block_on(async {
        let bus = system_bus(Duration::from_secs(125))
            .await
            .map_err(|error| error.to_string())?;
        let proxy = enrollment_proxy(&bus)
            .await
            .map_err(|error| error.to_string())?;
        let challenge: Vec<u8> = proxy
            .call("BeginEnrollment", &(public_key,))
            .await
            .map_err(enrollment_error)?;
        let fingerprint = key_fingerprint(public_key);
        let challenge: [u8; 32] = challenge
            .try_into()
            .map_err(|_| "Invalid enrollment challenge")?;
        let signature = runtime.sign_sudo_enrollment(EnrollmentRequest {
            uid: current_uid(),
            challenge,
            fingerprint,
        })?;
        proxy
            .call::<_, _, ()>("FinishEnrollment", &(challenge.as_slice(), signature))
            .await
            .map_err(enrollment_error)?;
        Ok(fingerprint)
    })
}

#[cfg(target_os = "linux")]
async fn system_bus(timeout: Duration) -> zbus::Result<Connection> {
    connection::Builder::system()
        .method_timeout(timeout)
        .build()
        .await
}

#[cfg(target_os = "linux")]
async fn enrollment_proxy(bus: &Connection) -> anyhow::Result<Proxy<'_>> {
    let daemon = DBusProxy::new(bus).await?;
    let name = zbus::names::BusName::try_from(ENROLLMENT_BUS_NAME)?;
    let owner = daemon.get_name_owner(name).await?;
    anyhow::ensure!(
        daemon
            .get_connection_unix_user(owner.as_ref().into())
            .await?
            == 0,
        "FactorSeal enrollment service is not running as root"
    );
    Ok(Proxy::new(
        bus,
        owner.to_string(),
        ENROLLMENT_OBJECT_PATH,
        ENROLLMENT_BUS_NAME,
    )
    .await?)
}

#[cfg(target_os = "linux")]
fn enrollment_error(error: zbus::Error) -> String {
    if let zbus::Error::MethodError(_, Some(message), _) = error {
        return message;
    }
    error.to_string()
}

#[cfg(target_os = "macos")]
fn read_status() -> anyhow::Result<Status> {
    Ok(factorseal::sudo::macos::status()?)
}

#[cfg(target_os = "macos")]
fn enroll(runtime: &DesktopRuntime, public_key: &[u8]) -> Result<[u8; 32], String> {
    factorseal::sudo::macos::enroll(public_key, |request| runtime.sign_sudo_enrollment(request))
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;

    #[test]
    fn only_interactive_enrollment_can_be_revoked() {
        let mut enrollment = Enrollment::default();
        for status in [
            Status::Disabled,
            Status::ManagedWithoutKey,
            Status::Managed([7; 32]),
            Status::Unenrolled,
        ] {
            enrollment.finish_load(Ok(status));
            assert_eq!(enrollment.revocable(), None);
        }
        enrollment.finish_load(Ok(Status::Enrolled([7; 32])));
        assert_eq!(enrollment.revocable(), Some([7; 32]));
        enrollment.finish_load(Err(anyhow::anyhow!("timeout")));
        assert_eq!(enrollment.revocable(), None);
    }

    #[test]
    fn revocation_refreshes_the_pin_and_reports_cache_failures() {
        let mut enrollment = Enrollment::default();
        enrollment.finish_load(Ok(Status::Enrolled([1; 32])));
        enrollment.finish_revocation(Err("cancelled".into()), Ok(Status::Enrolled([2; 32])));
        assert_eq!(enrollment.revocable(), Some([2; 32]));
        assert_eq!(enrollment.error.as_deref(), Some("cancelled"));
        enrollment.finish_revocation(Ok(false), Err(anyhow::anyhow!("timeout")));
        assert!(enrollment.revocable().is_none());
        assert!(enrollment.error.as_deref().unwrap().contains("sudo -K"));
        enrollment.finish_revocation(Ok(true), Ok(Status::Unenrolled));
        assert!(enrollment.revocable().is_none());
        assert!(enrollment.error.is_none());
    }

    #[test]
    fn configured_modes_do_not_require_a_service_when_enrollment_is_off() {
        let offline = || panic!("unexpected system bus query");
        let key = [42; 32];
        let status = status_for_mode(Some("managed"), || Ok(Some(key)), offline).unwrap();
        assert!(matches!(status, Status::Managed(pin) if pin == key));
        let status = status_for_mode(Some("managed"), || Ok(None), offline).unwrap();
        assert!(matches!(status, Status::ManagedWithoutKey));
        let status = status_for_mode(
            Some("disabled"),
            || panic!("unexpected key lookup"),
            offline,
        )
        .unwrap();
        assert!(matches!(status, Status::Disabled));
    }

    #[test]
    fn standalone_managed_key_is_detected_but_service_outages_are_reported() {
        let missing = || Err(zbus::fdo::Error::NameHasNoOwner(ENROLLMENT_BUS_NAME.into()).into());
        let key = || Ok(Some([42; 32]));
        assert!(matches!(
            status_for_mode(None, key, missing),
            Ok(Status::Managed(_))
        ));
        assert!(status_for_mode(Some("interactive"), key, missing).is_err());
        assert!(status_for_mode(None, || Ok(None), missing).is_err());
        assert!(status_for_mode(None, key, || Err(anyhow::anyhow!("timeout"))).is_err());
    }

    #[test]
    fn missing_enrollment_service_is_distinct_from_an_unenrolled_account() {
        let mut enrollment = Enrollment::default();
        let error = zbus::fdo::Error::NameHasNoOwner(ENROLLMENT_BUS_NAME.into());
        enrollment.finish_load(Err(error.into()));
        assert!(enrollment.status.is_none());
        assert_eq!(enrollment.error.as_deref(), Some(SERVICE_UNAVAILABLE));
    }

    #[test]
    fn failed_refresh_clears_stale_status_and_retry_recovers() {
        let mut enrollment = Enrollment {
            status: Some(Status::Unenrolled),
            busy: true,
            error: None,
        };
        enrollment.finish_load(Err(anyhow::anyhow!("timeout")));
        assert!(!enrollment.busy);
        assert!(enrollment.status.is_none());
        assert_eq!(enrollment.error.as_deref(), Some(STATUS_FAILED));

        enrollment.finish_load(Ok(Status::Enrolled([7; 32])));
        assert!(matches!(enrollment.status, Some(Status::Enrolled(_))));
        assert!(enrollment.error.is_none());
    }
}
