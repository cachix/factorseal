#[cfg(target_os = "linux")]
fn main() -> Result<(), Box<dyn std::error::Error>> {
    factorseal_sudo::enrollment_service::run()
}

#[cfg(target_os = "macos")]
fn main() -> std::io::Result<()> {
    factorseal_sudo::macos::enroll_as_admin()
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn main() {
    eprintln!("FactorSeal sudo enrollment requires Linux or macOS");
    std::process::exit(1);
}
