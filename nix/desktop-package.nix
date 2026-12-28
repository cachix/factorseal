{
  lib,
  callPackage,
  pkgs,
  makeRustPlatform,
  stdenv,
  pkg-config,
  wrapGAppsHook4,
  gtk4,
  libxkbcommon,
  qt6,
  vulkan-loader,
  sentryDsn ? lib.removeSuffix "\n" (builtins.readFile ../factorseal-desktop/sentry-dsn.txt),
  sentryEnvironment ? "production",
}:

let
  cliPackage = callPackage ./package.nix { };
  # GPUI needs a newer compiler than the pinned nixpkgs provides. Use the
  # rust-overlay revision already pinned for the development shell.
  overlay = (builtins.fromJSON (builtins.readFile ../devenv.lock)).nodes.rust-overlay.locked;
  rustOverlay = builtins.fetchTarball {
    url = "https://github.com/oxalica/rust-overlay/archive/${overlay.rev}.tar.gz";
    sha256 = overlay.narHash;
  };
  rust = (pkgs.extend (import rustOverlay)).rust-bin.stable."1.101.0".minimal;
  rustPlatform = makeRustPlatform {
    cargo = rust;
    rustc = rust;
  };
in
rustPlatform.buildRustPackage {
  pname = "factorseal-desktop";
  version = "0.1.0";
  FACTORSEAL_SENTRY_DSN = sentryDsn;
  FACTORSEAL_SENTRY_ENVIRONMENT = sentryEnvironment;

  src = lib.fileset.toSource {
    root = ../.;
    fileset = lib.fileset.unions [
      ../Cargo.lock
      ../Cargo.toml
      ../build.rs
      ../assets
      ../crates
      ../factorseal-desktop
      ../factorseal-mobile/core
      ../platform/gpui
      ../src
    ];
  };

  cargoLock = {
    lockFile = ../Cargo.lock;
    outputHashes = import ./cargo-output-hashes.nix { inherit lib; };
  };

  nativeBuildInputs = [
    pkg-config
    qt6.wrapQtAppsHook
    wrapGAppsHook4
  ];
  buildInputs = [
    gtk4
    libxkbcommon
    qt6.qtbase
    vulkan-loader
  ];

  # Newer nixpkgs require a system AWS-LC during configure. Keep using the
  # copy pinned by aws-lc-sys without changing how other libraries are found.
  preBuild = ''
    export AWS_LC_SYS_USE_SYSTEM=0
  '';

  cargoBuildFlags = [
    "--package=factorseal-desktop"
  ];

  doCheck = false;
  strictDeps = true;
  # Keep release line tables for backtraces, but compress them below so caller
  # authentication does not have to hash hundreds of megabytes of debug data.
  dontStrip = true;

  installPhase = ''
    runHook preInstall

    install -Dm0755 \
      target/${stdenv.hostPlatform.rust.rustcTarget}/release/factorseal-desktop \
      "$out/bin/factorseal-desktop"
    ${stdenv.cc.targetPrefix}objcopy --compress-debug-sections=zlib "$out/bin/factorseal-desktop"
    install -Dm0644 ${../assets/logo/factorseal-app-icon.svg} \
      "$out/share/icons/hicolor/scalable/apps/dev.factorseal.Desktop.svg"
    install -Dm0644 ${../assets/logo/dev.factorseal.Desktop-symbolic.svg} \
      "$out/share/icons/hicolor/scalable/status/dev.factorseal.Desktop-symbolic.svg"
    install -Dm0644 ${../assets/logo/dev.factorseal.Desktop-light-symbolic.svg} \
      "$out/share/icons/hicolor/scalable/status/dev.factorseal.Desktop-light-symbolic.svg"
    mkdir -p "$out/share/applications"
    substitute ${../packaging/linux/dev.factorseal.Desktop.desktop.in} \
      "$out/share/applications/dev.factorseal.Desktop.desktop" \
      --replace-fail "@DESKTOP_EXECUTABLE@" "$out/bin/factorseal-desktop"
    mkdir -p "$out/share/dbus-1/services"
    substitute ${../packaging/linux/org.freedesktop.secrets.service.in} \
      "$out/share/dbus-1/services/org.freedesktop.secrets.service" \
      --replace-fail "@DESKTOP_EXECUTABLE@" "$out/bin/factorseal-desktop"

    runHook postInstall
  '';

  preFixup = ''
    gappsWrapperArgs+=(--set-default FACTORSEAL_CLI_EXECUTABLE "${cliPackage}/bin/factorseal")
  '';

  meta = {
    description = "Graphical host for the FactorSeal hardware-backed vault";
    homepage = "https://github.com/domenkozar/factorseal";
    license = with lib.licenses; [
      asl20
      ofl
    ];
    mainProgram = "factorseal-desktop";
    platforms = lib.platforms.linux;
  };
}
