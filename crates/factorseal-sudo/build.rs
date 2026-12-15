fn main() {
    if std::env::var_os("CARGO_FEATURE_PAM_MODULE").is_some()
        && std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("linux")
    {
        // Older distributions ship libpam without a pkg-config file.
        if pkg_config::probe_library("pam").is_err() {
            println!("cargo:rustc-link-lib=pam");
        }
    }
}
