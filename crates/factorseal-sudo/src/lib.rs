//! Local sudo approval between PAM and FactorSeal Desktop.
#![cfg(any(target_os = "linux", target_os = "macos"))]

use std::io::{self, Read, Write};
use std::os::unix::net::{UnixListener, UnixStream};
#[cfg(target_os = "linux")]
use std::os::{linux::net::SocketAddrExt as _, unix::net::SocketAddr};
use std::time::Duration;

#[cfg(target_os = "linux")]
use nix::sys::socket::{getsockopt, sockopt::PeerCredentials};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};

#[cfg(all(feature = "enrollment-service", target_os = "linux"))]
pub mod enrollment_service;
#[cfg(target_os = "macos")]
pub mod macos;
#[cfg(all(test, target_os = "linux"))]
#[path = "macos/policy.rs"]
mod macos_policy;
#[cfg(feature = "pam-module")]
mod pam;
mod pins;

pub const APPROVAL_TIMEOUT: Duration = Duration::from_secs(30);
pub const ENROLLMENT_BUS_NAME: &str = "dev.factorseal.SudoEnrollment";
pub const ENROLLMENT_OBJECT_PATH: &str = "/dev/factorseal/SudoEnrollment";
pub const PUBLIC_KEY_BYTES: usize = 1952;
pub const SIGNATURE_BYTES: usize = 3309;
const MAX_INVOCATION_BYTES: usize = 32 * 1024;
// A short, closed reply can only signal failure. Success always requires a
// complete, verified signature, including when its prefix matches this tag.
const BUSY: &[u8] = b"factorseal/sudo-busy/v1";
const DOMAIN: &[u8] = b"factorseal/sudo-approval/v1\0";
const ENROLLMENT_DOMAIN: &[u8] = b"factorseal/sudo-enrollment/v1\0";

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    pub uid: u32,
    pub challenge: [u8; 32],
    pub invocation: String,
}

impl Request {
    /// The displayed invocation and account are covered by the same signature
    /// as the fresh PAM challenge.
    pub fn payload(&self) -> io::Result<Vec<u8>> {
        let invocation = self.invocation.as_bytes();
        if self.uid == 0
            || invocation.is_empty()
            || invocation.len() > MAX_INVOCATION_BYTES
            || !invocation.iter().all(|byte| (b' '..=b'~').contains(byte))
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid sudo request",
            ));
        }
        let mut bytes = DOMAIN.to_vec();
        bytes.extend(self.uid.to_be_bytes());
        bytes.extend(self.challenge);
        let length = u16::try_from(invocation.len()).map_err(invalid_data)?;
        bytes.extend(length.to_be_bytes());
        bytes.extend(invocation);
        Ok(bytes)
    }

    pub fn read(mut reader: impl Read) -> io::Result<Self> {
        let mut domain = [0; DOMAIN.len()];
        let mut uid = [0; 4];
        let mut challenge = [0; 32];
        let mut length = [0; 2];
        reader.read_exact(&mut domain)?;
        reader.read_exact(&mut uid)?;
        reader.read_exact(&mut challenge)?;
        reader.read_exact(&mut length)?;
        let length = usize::from(u16::from_be_bytes(length));
        if domain != DOMAIN || length > MAX_INVOCATION_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid sudo frame",
            ));
        }
        let mut bytes = vec![0; length];
        reader.read_exact(&mut bytes)?;
        let request = Self {
            uid: u32::from_be_bytes(uid),
            challenge,
            invocation: String::from_utf8(bytes).map_err(invalid_data)?,
        };
        request.payload()?;
        Ok(request)
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct EnrollmentRequest {
    pub uid: u32,
    pub challenge: [u8; 32],
    pub fingerprint: [u8; 32],
}

impl EnrollmentRequest {
    #[must_use]
    pub fn payload(&self) -> Vec<u8> {
        let mut bytes = ENROLLMENT_DOMAIN.to_vec();
        bytes.extend(self.uid.to_be_bytes());
        bytes.extend(self.challenge);
        bytes.extend(self.fingerprint);
        bytes
    }
}

#[must_use]
pub fn key_fingerprint(public_key: &[u8]) -> [u8; 32] {
    Sha256::digest(public_key).into()
}

#[must_use]
pub fn display_fingerprint(fingerprint: &[u8; 32]) -> String {
    use std::fmt::Write as _;

    let mut display = String::new();
    for (index, byte) in fingerprint.iter().enumerate() {
        if index != 0 && index % 4 == 0 {
            display.push(' ');
        }
        let _ = write!(display, "{byte:02x}");
    }
    display
}

pub fn listen(public_key: &[u8]) -> io::Result<UnixListener> {
    #[cfg(target_os = "macos")]
    return macos::listen(public_key);
    #[cfg(target_os = "linux")]
    UnixListener::bind_addr(&SocketAddr::from_abstract_name(socket_name(
        current_uid(),
        public_key,
    ))?)
}

#[must_use]
pub fn current_uid() -> u32 {
    nix::unistd::getuid().as_raw()
}

/// Desktop can display administrator-managed enrollment even on systems
/// without the interactive service. PAM always performs its own lookup.
pub fn managed_fingerprint() -> io::Result<Option<[u8; 32]>> {
    pins::read(std::path::Path::new(pins::DECLARATIVE_DIR), current_uid())
        .map(|key| key.map(|bytes| key_fingerprint(&bytes)))
}

/// Accept framed requests only from a root process.
pub fn read_pam_request(stream: &UnixStream) -> io::Result<Request> {
    if peer_uid(stream)? != 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "sudo peer is not root",
        ));
    }
    stream.set_read_timeout(Some(Duration::from_secs(2)))?;
    let request = Request::read(stream)?;
    if request.uid != current_uid() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "sudo account mismatch",
        ));
    }
    Ok(request)
}

pub fn send_signature(mut stream: UnixStream, signature: &[u8]) -> io::Result<()> {
    if signature.len() != SIGNATURE_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid sudo signature size",
        ));
    }
    stream.set_write_timeout(Some(Duration::from_secs(2)))?;
    stream.write_all(signature)
}

pub fn send_busy(mut stream: UnixStream) -> io::Result<()> {
    stream.set_write_timeout(Some(Duration::from_secs(2)))?;
    stream.write_all(BUSY)
}

fn peer_uid(stream: &UnixStream) -> io::Result<u32> {
    #[cfg(target_os = "macos")]
    return Ok(nix::unistd::getpeereid(stream)?.0.as_raw());
    #[cfg(target_os = "linux")]
    Ok(getsockopt(stream, PeerCredentials)?.uid())
}

#[cfg(target_os = "linux")]
fn socket_name(uid: u32, public_key: &[u8]) -> Vec<u8> {
    let mut name = format!("factorseal-sudo-v1/{uid}/").into_bytes();
    name.extend(key_fingerprint(public_key));
    name
}

#[cfg(any(feature = "pam-module", feature = "enrollment-service"))]
fn connect_desktop(uid: u32, key: &pins::PublicKey) -> io::Result<UnixStream> {
    use std::os::fd::{AsFd as _, AsRawFd as _};

    use nix::poll::{PollFd, PollFlags, poll};
    use nix::sys::socket::{
        AddressFamily, SockFlag, SockType, UnixAddr, connect, socket, sockopt::SocketError,
    };

    #[cfg(target_os = "linux")]
    let address = UnixAddr::new_abstract(&socket_name(uid, key))?;
    #[cfg(target_os = "macos")]
    let address = UnixAddr::new(&macos::socket_path(uid, key))?;
    #[cfg(target_os = "linux")]
    let flags = SockFlag::SOCK_NONBLOCK | SockFlag::SOCK_CLOEXEC;
    #[cfg(target_os = "macos")]
    let flags = SockFlag::empty();
    let stream = UnixStream::from(socket(AddressFamily::Unix, SockType::Stream, flags, None)?);
    #[cfg(target_os = "macos")]
    stream.set_nonblocking(true)?;
    match connect(stream.as_raw_fd(), &address) {
        Ok(()) => {}
        Err(nix::errno::Errno::EINPROGRESS) => {
            let mut pending = [PollFd::new(stream.as_fd(), PollFlags::POLLOUT)];
            if poll(&mut pending, 1000_u16)? == 0
                || nix::sys::socket::getsockopt(&stream, SocketError)? != 0
            {
                return Err(io::Error::other("could not reach FactorSeal Desktop"));
            }
        }
        Err(error) => return Err(error.into()),
    }
    if peer_uid(&stream)? != uid {
        return Err(io::Error::other(
            "sudo approval peer belongs to another account",
        ));
    }
    stream.set_nonblocking(false)?;
    Ok(stream)
}

#[cfg(any(feature = "pam-module", feature = "enrollment-service"))]
fn verify_signature(
    key: &[u8; PUBLIC_KEY_BYTES],
    payload: &[u8],
    signature: &[u8],
) -> io::Result<()> {
    use ml_dsa::{KeyInit as _, MlDsa65, Signature, Verifier as _, VerifyingKey};

    let key = VerifyingKey::<MlDsa65>::new(&(*key).into());
    let signature = Signature::<MlDsa65>::try_from(signature).map_err(invalid_data)?;
    key.verify(payload, &signature).map_err(invalid_data)
}

#[allow(clippy::needless_pass_by_value)]
fn invalid_data(error: impl std::error::Error + Send + Sync + 'static) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, error)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn request_binds_account_challenge_and_safe_display_text() {
        let request = Request {
            uid: 1000,
            challenge: [42; 32],
            invocation: "sudo \"id\"".into(),
        };
        let payload = request.payload().unwrap();
        assert_eq!(Request::read(payload.as_slice()).unwrap(), request);
        assert!(Request::read(&payload[..payload.len() - 1]).is_err());
        assert_ne!(
            Request {
                uid: 1001,
                ..request.clone()
            }
            .payload()
            .unwrap(),
            payload
        );
        assert_ne!(
            Request {
                challenge: [43; 32],
                ..request.clone()
            }
            .payload()
            .unwrap(),
            payload
        );
        for invocation in ["sudo\nreboot", "sudo \x1b[0m", "sudo \u{202e}id", ""] {
            assert!(
                Request {
                    invocation: invocation.into(),
                    ..request.clone()
                }
                .payload()
                .is_err()
            );
        }
    }

    #[test]
    fn ordinary_user_cannot_create_a_desktop_approval_request() {
        if nix::unistd::getuid().is_root() {
            return;
        }
        let (_, client) = UnixStream::pair().unwrap();
        assert_eq!(
            read_pam_request(&client).unwrap_err().kind(),
            io::ErrorKind::PermissionDenied
        );
    }
}
