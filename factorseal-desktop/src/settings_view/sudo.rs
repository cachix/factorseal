use std::sync::Arc;
use std::time::Duration;

use factorseal::VaultMetadata;
use factorseal::sudo::{
    ENROLLMENT_BUS_NAME, ENROLLMENT_OBJECT_PATH, EnrollmentRequest, current_uid,
    display_fingerprint, key_fingerprint,
};
use gpui::{Context, Div, div, prelude::*};
use gpui_component::{ActiveTheme as _, Disableable as _, StyledExt as _, h_flex, v_flex};
use zbus::{Connection, Proxy, connection, fdo::DBusProxy};

use super::SettingsView;
use crate::app::{RuntimeGlobal, sudo};
use crate::appearance::TypeScale as _;
use crate::controls::button;
use crate::runtime::DesktopRuntime;

const LISTENER_UNAVAILABLE: &str =
    "Sudo approvals are unavailable for this vault. Lock and unlock the vault to retry.";

#[derive(Default)]
pub(super) struct Enrollment {
    status: Option<Status>,
    busy: bool,
    error: Option<String>,
}

enum Status {
    Managed([u8; 32]),
    Enrolled([u8; 32]),
    Unenrolled,
}

impl SettingsView {
    pub(super) fn load_sudo_enrollment(&mut self, cx: &mut Context<Self>) {
        if self.sudo.busy {
            return;
        }
        self.sudo.busy = true;
        self.sudo.error = None;
        cx.spawn(async move |view, cx| {
            let result = smol::unblock(read_status).await;
            let _ = view.update(cx, |view, cx| {
                view.sudo.status = result.ok();
                view.sudo.busy = false;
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
    ) -> Option<Div> {
        let status = self.sudo.status.as_ref()?;
        let key = metadata.map(VaultMetadata::public_signing_key);
        let fingerprint = key.map(key_fingerprint);
        let mut section = v_flex()
            .gap_2()
            .pt_3()
            .child(div().text_body().font_semibold().child("Sudo approvals"));
        if unlocked
            && fingerprint
                .as_ref()
                .is_some_and(|pin| !sudo::listening(pin, cx))
        {
            return Some(
                section.child(
                    div()
                        .text_color(cx.theme().danger)
                        .child(LISTENER_UNAVAILABLE),
                ),
            );
        }
        let (label, active) = match status {
            Status::Managed(pin) => {
                let message = if fingerprint.as_ref() == Some(pin) {
                    "Enabled by the system configuration."
                } else {
                    "The system configuration manages the sudo key for this account."
                };
                return Some(section.child(Self::note(message, cx)));
            }
            Status::Enrolled(pin) if fingerprint.as_ref() == Some(pin) => {
                return Some(section.child(Self::note("Enabled for this vault.", cx)));
            }
            Status::Enrolled(_) => ("Replace sudo key", true),
            Status::Unenrolled => ("Enable sudo approvals", false),
        };
        if let Some(key) = key.filter(|_| unlocked) {
            let public_key = key.to_vec();
            section = section
                .child(Self::note(
                    if active {
                        "Another vault key is enrolled. Verify this vault’s fingerprint in the administrator prompt to replace it."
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
        Some(
            section.when_some(self.sudo.error.as_ref(), |section, error| {
                section.child(div().text_color(cx.theme().danger).child(error.clone()))
            }),
        )
    }

    fn enroll_sudo(&mut self, public_key: Vec<u8>, cx: &mut Context<Self>) {
        if self.sudo.busy {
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

fn read_status() -> anyhow::Result<Status> {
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

async fn system_bus(timeout: Duration) -> zbus::Result<Connection> {
    connection::Builder::system()
        .method_timeout(timeout)
        .build()
        .await
}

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

fn enrollment_error(error: zbus::Error) -> String {
    if let zbus::Error::MethodError(_, Some(message), _) = error {
        return message;
    }
    error.to_string()
}
