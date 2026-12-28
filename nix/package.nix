{
  lib,
  rustPlatform,
  stdenv,
  pkg-config,
  linux-pam,
  aws-lc,
}:

rustPlatform.buildRustPackage {
  pname = "factorseal";
  version = "0.1.0";

  src = lib.fileset.toSource {
    root = ../.;
    fileset = lib.fileset.unions [
      ../Cargo.lock
      ../Cargo.toml
      ../build.rs
      ../crates
      ../factorseal-desktop
      ../factorseal-mobile/core
      ../src
    ];
  };

  cargoLock = {
    lockFile = ../Cargo.lock;
    outputHashes = import ./cargo-output-hashes.nix { inherit lib; };
  };

  nativeBuildInputs = [ pkg-config ];
  buildInputs = [
    linux-pam
    aws-lc
  ];

  cargoBuildFlags = [
    "--no-default-features"
    "--features=vault,cli,hardware,secretspec-provider,personal-sync-network,browser"
    "--bin=factorseal"
    "--bin=factorseal-parser"
    "--bin=factorseal-network"
    "--bin=factorseal-browser"
  ];

  postBuild = ''
    cargo build --offline --locked --release --target ${stdenv.hostPlatform.rust.rustcTarget} \
      -p factorseal-sudo --features pam-module,enrollment-service
  '';

  doCheck = false;
  strictDeps = true;
  # Keep release line tables for backtraces, but compress them below so caller
  # authentication does not have to hash hundreds of megabytes of debug data.
  dontStrip = true;

  installPhase = ''
    runHook preInstall

    install -Dm0755 target/${stdenv.hostPlatform.rust.rustcTarget}/release/factorseal \
      "$out/bin/factorseal"
    ${stdenv.cc.targetPrefix}objcopy --compress-debug-sections=zlib "$out/bin/factorseal"
    for helper in factorseal-parser factorseal-network factorseal-browser; do
      install -Dm0755 target/${stdenv.hostPlatform.rust.rustcTarget}/release/$helper \
        "$out/bin/$helper"
      ${stdenv.cc.targetPrefix}objcopy --compress-debug-sections=zlib "$out/bin/$helper"
    done
    install -Dm0755 target/${stdenv.hostPlatform.rust.rustcTarget}/release/libfactorseal_sudo.so \
      "$out/lib/security/pam_factorseal.so"
    install -Dm0755 target/${stdenv.hostPlatform.rust.rustcTarget}/release/factorseal-sudo-enrollment \
      "$out/libexec/factorseal-sudo-enrollment"
    install -Dm0755 ${../packaging/linux/factorseal-start} \
      "$out/bin/factorseal-start"
    substitute ${../packaging/linux/factorseal.service.in} \
      factorseal.service --replace-fail "@INSTALL_DIR@" "$out/bin"
    install -Dm0644 factorseal.service \
      "$out/share/systemd/user/factorseal.service"
    patchShebangs "$out/bin/factorseal-start"

    runHook postInstall
  '';

  meta = {
    description = "Hardware-bound Factorseal vault with a keyring interface";
    homepage = "https://github.com/domenkozar/factorseal";
    license = lib.licenses.asl20;
    mainProgram = "factorseal";
    platforms = lib.platforms.linux;
  };
}
