#[cfg(not(target_family = "wasm"))]
pub(crate) use smol::unblock;

#[cfg(target_family = "wasm")]
pub(crate) fn unblock<T>(work: impl FnOnce() -> T) -> std::future::Ready<T> {
    std::future::ready(work())
}

#[cfg(not(target_family = "wasm"))]
pub(crate) fn host_name() -> String {
    gethostname::gethostname().to_string_lossy().into_owned()
}

#[cfg(target_family = "wasm")]
pub(crate) fn host_name() -> String {
    "john-laptop".to_owned()
}
