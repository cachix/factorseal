//! Private helper processes. The public visibility serves the packaged helper
//! entry points; this is not an application-facing protocol or grant surface.

mod codec;
pub mod parser;
mod process;
mod sandbox;
#[cfg(windows)]
pub(crate) mod windows;

#[cfg(feature = "personal-sync-network")]
pub mod network;

pub use process::helper_executable;

// Cargo 1.101 moved unit tests from deps to build/<package>/<hash>/out.
// A separate Cargo build-dir can still point tests at the installed binaries.
#[cfg(test)]
pub(crate) fn test_binary_dir(directory: &std::path::Path) -> std::path::PathBuf {
    if let Some(path) = std::env::var_os("FACTORSEAL_TEST_HELPER_DIR") {
        return path.into();
    }
    if directory.ends_with("out")
        && let Some(build) = directory.ancestors().nth(3)
        && build.ends_with("build")
        && let Some(profile) = build.parent()
    {
        return profile.to_path_buf();
    }
    if directory.ends_with("deps")
        && let Some(profile) = directory.parent()
    {
        return profile.to_path_buf();
    }
    directory.to_path_buf()
}
