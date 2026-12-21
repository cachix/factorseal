# Using FactorSeal

## Unseal

| Device | Unseal with |
| --- | --- |
| Mac | Password, Touch ID, both, or either |
| Windows | Password, Windows Hello, both, or either |
| Linux | Password |
| Phone | Password, fingerprint or face, both, or either |

The vault seals again when you lock the screen, sleep or log out. It also seals
after 5 minutes idle and 8 hours in total. Change both in **Settings**.

## Pair a device

1. Open **Devices** and choose **Connect a device**.
2. Scan or paste the code on the other device.
3. Check that both devices show the same code.

Only personal secrets sync.

## Website passkeys

Update FactorSeal on all paired devices before using passkeys. In the
[Chromium extension](../extensions/browser/README.md#website-passkeys), pair
the browser, enable detection for the HTTPS site and reload it. Choose the
site's passkey option. Check the domain and account in Desktop, then verify
with a vault unlock method. Unsupported requests go to the browser.

Open the Website Login to see or remove individual passkeys. Active passkeys
sync with the login and are included in encrypted FactorSeal backups. Skipping
a login during restore skips its passkeys too. To revoke access for all copies,
remove the credential in the website's account settings as well.

## Back up

**Back up vault** saves an encrypted file with its own passphrase. Restore it
on any device.

Keep a backup or a second paired device. A copy of the vault folder only opens
on the same device, so it does not count.

**Transfer credentials** moves logins to and from Bitwarden, 1Password and
KeePass. See [Switch password managers](migrate.md).

## Use it from programs

Programs ask for secrets through the `factorseal` command, and you approve each
one. See [Command line](cli.md).

FactorSeal also works as a [SecretSpec](https://secretspec.dev) provider,
`factorseal://default`. On Linux, Desktop is the system keyring and can keep
your [Wi-Fi passwords](network-manager.md).

## Troubleshooting

### "no supported hardware security backend is available"

FactorSeal cannot reach the security chip. On Linux, add your user to the `tss`
group and log in again. Check that TPM 2.0 is on in your firmware settings.

### No approval popup on macOS or Windows

Desktop asks about programs only on Linux. Elsewhere, approve them with
`factorseal permissions watch --prompt`.

### Sync does not start on Linux

Sync needs Linux 6.2 or later. Older kernels, like the ones in Debian 12 and
Ubuntu 22.04, cannot run it.

### The browser extension cannot find Desktop

Start Desktop once so it registers with your browsers. The extension works
with Desktop, not with `factorseal agent`.

### Something else

Ask on [Discord](https://discord.gg/naMgvexb6q) or open an
[issue](https://github.com/cachix/factorseal/issues). To attach a report, export
it under **Settings**, then **Diagnostics**. If Desktop does not open, run
`factorseal diagnostics --output report.json`.
