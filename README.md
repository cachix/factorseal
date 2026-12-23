<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/logo/factorseal-mark-paper.svg">
    <img src="assets/logo/factorseal-mark-ink.svg" alt="FactorSeal logo" width="120">
  </picture>
</p>

<h1 align="center">FactorSeal</h1>

A local vault for passwords and application secrets, protected by your device's
hardware. Sync personal items across your devices without cloud storage.

Your programs can ask it for secrets too. You see which program asks before it
gets one.

## Requirements

- Linux or Windows with TPM 2.0
- A Mac with a Secure Enclave, macOS 26+
- Android 10+ or iOS 16+

## Install

Download it for Mac and Windows from
[releases](https://github.com/cachix/factorseal/releases). On Linux, run it with
Nix:

```console
$ nix run github:cachix/factorseal#factorseal-desktop
```

On NixOS, use the [module](docs/nixos.md). It also makes FactorSeal your system
keyring. On Linux and macOS, Desktop lets you [approve sudo requests](docs/usage.md#approve-sudo)
from your unlocked vault.

The [browser extension](extensions/browser/README.md) detects login forms and
fills credentials after Desktop approval. Install it from the
[Chrome Web Store](https://chromewebstore.google.com/detail/factorseal/dpfkfmddmpbpnkhbmdaaoleiackehgjb).

## Get started

1. Open FactorSeal and create your vault.
2. Import your logins under **Transfer credentials**.
3. Pair your phone under **Devices**.

## License

[Apache-2.0](LICENSE). Desktop bundles IBM Plex Sans and IBM Plex Mono under the
SIL Open Font License 1.1 ([Sans](assets/fonts/ibm-plex-sans/license.txt),
[Mono](assets/fonts/ibm-plex-mono/license.txt)).
