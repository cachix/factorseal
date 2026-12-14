fn main() {
    // Reject missing host entry points when linking the APK's native library.
    // Otherwise the error only appears when Android loads the app.
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("android") {
        println!("cargo::rustc-link-arg-cdylib=-Wl,--no-undefined");
    }
}
