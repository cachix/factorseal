fn main() {
    // Reject missing host entry points when linking the APK's native library.
    // Otherwise the error only appears when Android loads the app.
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("android") {
        println!("cargo::rustc-link-arg-cdylib=-Wl,--no-undefined");
        // Every supported Android version can read the packed form.
        println!(
            "cargo::rustc-link-arg-cdylib=-Wl,--pack-dyn-relocs=android+relr,--use-android-relr-tags"
        );
    }
}
