# Packaging

| Command | Builds |
| --- | --- |
| `build-unix.sh linux` | Tarball with binaries, systemd units, the sudo PAM module and enrollment policies |
| `build-unix.sh macos` | App, sudo PAM module and enrollment helper, signed when `FACTORSEAL_MACOS_DEVELOPMENT_TEAM` is set, and an unsigned `.pkg` |
| `build-windows.ps1` | ZIP, signed with `-SigningCertificateThumbprint` and `-TimestampUrl` |
| `build-windows-msix.ps1` | MSIX for the Microsoft Store |

Every package must ship `factorseal`, `factorseal-parser`, `factorseal-network`
and `factorseal-browser` from one build. Desktop, where a package includes it,
comes from that same build.

## NixOS

See [NixOS](../docs/nixos.md).

## Running without Desktop

`factorseal agent` needs your password, if the vault uses one, when it unseals.
It reads it from `--password-file`, from an `--askpass` helper, or from the
terminal. On Linux, `factorseal-start` starts the service and asks for the
password.

The Linux tarball's systemd unit expects the binaries in `/usr/local/bin`.

## Linux sudo approvals

On NixOS use the [module](../docs/nixos.md#sudo-approvals). For other systemd
distributions, install a matching FactorSeal Desktop build separately.
Keep an independent administrator session available while changing PAM.

1. Install `lib/security/pam_factorseal.so` and `libexec/factorseal-sudo-enrollment`
   from the Linux archive under `/usr/local`. Only root should be able to
   modify these files or their parent directories.
2. Install the system unit from `share/systemd/system` in `/etc/systemd/system`,
   the system bus policy from `share/dbus-1/system.d` in `/etc/dbus-1/system.d`,
   and the policy from `share/polkit-1/actions` in the system polkit action
   directory. Reload systemd and the system D-Bus configuration, then enable
   and start `factorseal-sudo-enrollment.service`.
3. Add the following auth rule to the sudo PAM stack before the password
   prompt and alternative authenticators such as optional fingerprint login.
   Preserve required policy checks and additional factors before this rule,
   as success ends the auth stack. Keep account and session rules intact.
   Apply the same change to `sudo-i` if it has a separate stack.

```pam
auth [success=done ignore=ignore default=die] /usr/local/lib/security/pam_factorseal.so allow_enrollment
```

Follow the [Desktop enrollment steps](../docs/usage.md#approve-sudo).
Accounts without a key continue through the existing PAM stack. Enrolled
accounts require approval from the unlocked vault for fresh authentication.
To revoke an interactive key, choose **Disable sudo approvals** in Desktop's
Security settings. Install the updated polkit policy and restart the
enrollment service when upgrading to a version with revocation support.

For administrator-managed keys only, omit step 2 and the `allow_enrollment`
argument. Verify the vault's `public_signing_key` from `factorseal status`
and install its hex value on one line in `/etc/factorseal/sudo/<UID>.pub`.
The key file and its parent directories must be root-owned and unwritable
by group or other users. Allow the account to read its public key for Desktop
to display managed status without the service. To revoke access, remove the
managed key and any interactive key at `/var/lib/factorseal/sudo/<UID>.pub`
and clear cached sudo credentials for the account.

## macOS sudo approvals

Install the `.pkg` built for Apple Silicon with a development team. It places
`pam_factorseal.so` and `enroll` in the root-owned directory
`/Library/PrivilegedHelperTools/dev.factorseal.sudo/`. Installation leaves PAM
unchanged. Keep an independent administrator session available while testing.

On the standard [Apple sudo stack](https://github.com/apple-oss-distributions/sudo/blob/main/pam.d/sudo),
[enrollment in Desktop](../docs/usage.md#approve-sudo) asks macOS for
administrator authorization. Check the account ID and fingerprint. The
one-time helper verifies that the requesting Desktop owns the key and has
an active approval listener. It creates a missing `/etc/pam.d/sudo_local`
and saves the public key in `/etc/factorseal/enrolled/<UID>.pub`. A managed
key at `/etc/factorseal/sudo/<UID>.pub` takes precedence. Use root-owned
directories and files with modes 0755 and 0644 respectively.

FactorSeal leaves existing files in `/etc/pam.d` alone. If `sudo_local`
already enables Touch ID, an administrator can put the following two rules
before the first authentication rule there. Review the policy first. A
successful approval skips later authentication rules, so do not use this
setup where those checks are mandatory. Desktop declines enrollment if the
authentication rules in `/etc/pam.d/sudo` differ from Apple's defaults.

```text
auth       requisite      /Library/PrivilegedHelperTools/dev.factorseal.sudo/pam_factorseal.so verify
auth       sufficient     /Library/PrivilegedHelperTools/dev.factorseal.sudo/pam_factorseal.so complete
```

The first rule stops authentication on denial or failure for an enrolled
account. The second consumes a successful approval once. Both rules defer
to the existing configuration for accounts without a key.

**Disable sudo approvals** in Desktop's Security settings asks macOS for
administrator authorization and removes only the account's interactive key.
It leaves the shared PAM rules in place and clears the user's sudo cache.
For manual recovery, remove the account's interactive and managed keys from
the independent administrator session, then run `sudo -K` as that user.
Before uninstalling the system components, remove both FactorSeal rules
from `sudo_local`, preserving any other entries. Verify ordinary authentication
in a fresh terminal before closing the administrator session.

## Microsoft Store

```powershell
.\packaging\build-windows-msix.ps1 `
  -IdentityName 'FROM_PARTNER_CENTER' `
  -Publisher 'FROM_PARTNER_CENTER' `
  -PublisherDisplayName 'FROM_PARTNER_CENTER'
```

Submit the unsigned MSIX. The Store signs it. A `v` tag runs the same build in
CI when the `FACTORSEAL_STORE_*` repository variables are set.
