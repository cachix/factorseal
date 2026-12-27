# Development

On Linux, use [devenv](https://devenv.sh). On macOS and Windows, install Rust
1.101 or later and run the same `cargo` commands without `devenv shell --`.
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

### Test sudo on macOS

Use an Apple Silicon test Mac with macOS 14 or later, a team-signed build,
and an independent administrator session for [recovery](../packaging/README.md#macos-sudo-approvals).
CI checks the package and OpenPAM entry points without changing host policy.

1. Install the package and confirm normal sudo still works. Cancel enrollment
   in Desktop and verify that no key or PAM rule was written.
2. Enroll from the unlocked vault, comparing the account and fingerprint in
   the system prompt. Run `sudo -k id -u`, check the command, and approve.
   Expect `0`. Seal the vault and hide Desktop. Run the same command again.
   Desktop should appear. Unlocking must open a separate approval prompt.
   Approving should complete the original command. Repeat with cancellation,
   denial, a timeout, sealing during review and a stopped Desktop. Each must
   fail without falling back to a password or Touch ID.
3. Check that `sudoedit` is labeled correctly and that a second, unenrolled
   account still uses its existing authentication. Verify that changing the
   enrolled key during a pending approval invalidates the old request.
4. Lock the vault. Choose **Disable sudo approvals** in Security settings
   and cancel the administrator prompt. Verify that enrollment still applies.
   Repeat and authorize removal. Verify that `sudo id -u` asks for ordinary
   authentication even in a terminal with cached credentials. Confirm that
   re-enrollment works and that managed keys have no disable button.
   With an existing custom `sudo_local`, check that the file is preserved.

## Database dependencies

The Rust bindings, SQL frontend, AST and macros use Turso 0.9.0-pre.10
from crates.io. Only the engine and extensions use the fork that replaces
Chrono with `time`. The patch for the fork redirects its AST and macro
dependencies to crates.io so the engine and SQL parser share the same types.
Keep the Turso entries in sync across the root and fuzz manifests.

When [Turso ships a release without Chrono](https://github.com/tursodatabase/turso/issues/12496),
remove the Turso entries in both patch tables and the Turso Nix hash.
Refresh both lockfiles, run `python3 scripts/check-fuzz-lock.py` and test vault
migration and reopening.

## Linux desktop dependencies

Desktop uses the XDG FileChooser portal through GPUI. Install a portal backend
that implements FileChooser to use file dialogs on Linux.

The GPUI 0.3.0 patches backport ashpd 0.14 for portals and Skrifa for
font lookup and color glyph detection. The renderer pins cosmic-text for
fontdb 0.24, which includes its own subset of the old font parser. The Unix
AccessKit patch uses the AT-SPI port to zbus 6.

As compatible releases reach crates.io, remove the corresponding patches
and Nix hashes. Verify that only zbus 6 remains, that `ttf-parser` stays
out of Cargo.lock, and that SVG fallback and color fonts still render.
Run `python3 scripts/check-dependencies.py` and review the
[dependency policy](../security/dependency-exceptions.toml).

Both Linux theme bridges require native-theme 0.5.7. Its only use of
`serde_with` is the `skip_serializing_none` macro. The local compatibility
crate re-exports that macro from crates.io so the optional Chrono dependency
stays out of the product lockfile. Remove the patch and workspace member
when both bridges support a native-theme release without `serde_with`.

See also [Packaging](../packaging/README.md),
[Android and iOS](../factorseal-mobile/README.md),
[the browser extension](../extensions/browser/README.md) and
[fuzzing](../fuzz/README.md).
