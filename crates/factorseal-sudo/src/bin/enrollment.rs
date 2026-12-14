#[cfg(target_os = "linux")]
fn main() -> Result<(), Box<dyn std::error::Error>> {
    factorseal_sudo::enrollment_service::run()
}

#[cfg(not(target_os = "linux"))]
fn main() {
    eprintln!("FactorSeal sudo enrollment requires Linux");
    std::process::exit(1);
}
