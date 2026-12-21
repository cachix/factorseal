# Development

On Linux, use [devenv](https://devenv.sh). On macOS and Windows, install Rust
1.97 or later and run the same `cargo` commands without `devenv shell --`.
On macOS, run Desktop from `packaging/macos/Factorseal.xcodeproj` in Xcode 26 or
later. The Keychain refuses an unsigned binary.

```console
$ devenv shell -- cargo build --workspace --bins
$ devenv shell -- cargo run -p factorseal-desktop
```

`cargo run` does not rebuild the `factorseal` binaries Desktop starts, so build
the workspace again after you pull.

## Test

```console
$ devenv shell -- bash scripts/test-with-dbus.sh cargo test --workspace --all-targets --all-features
$ devenv shell -- cargo clippy --workspace --all-targets --all-features -- -D warnings
$ devenv shell -- cargo fmt --all -- --check
```

On macOS and Windows, run `cargo test --workspace --all-targets --all-features`
without the D-Bus script.

Tests use a mock chip. To test a real TPM, or the NixOS module in a VM:

```console
$ nix run .#acceptance-linux -- --root /absolute/test/root --password-file /private/file
$ nix build .#checks.x86_64-linux.nixos-module
$ nix build .#checks.x86_64-linux.nixos-module-desktop .#checks.x86_64-linux.nixos-module-sudo
```

The Desktop check evaluates the PAM rules for sudo and sudo-rs. The sudo
check runs each implementation in its own VM with the enrollment service,
a test signing client and a VM-only polkit rule. It covers login shells,
`sudoedit`, long commands, busy replies and key replacement during approval
with the default sudo retry policy. Building the PAM module outside
devenv needs the Linux-PAM development library (`libpam0g-dev` on Debian
and Ubuntu).

## Linux desktop dependencies

Desktop uses the XDG FileChooser portal through GPUI. Install a portal backend
that implements FileChooser to use file dialogs on Linux.

The remaining zbus 5 paths (DEP-7) are GPUI's oo7 and AT-SPI accessibility
dependencies. GPUI has merged its oo7 upgrade and still needs a compatible
release. See the [dependency policy](../security/dependency-exceptions.toml)
for the current RustSec exceptions and migration tasks.

See also [Packaging](../packaging/README.md),
[Android and iOS](../factorseal-mobile/README.md),
[the browser extension](../extensions/browser/README.md) and
[fuzzing](../fuzz/README.md).
