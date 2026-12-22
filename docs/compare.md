# Compare password managers

With FactorSeal, you can sync logins without an account or a shared database
file. Each device has its own hardware-protected vault. You can pair a new
laptop with your phone, but if you lose both, you’ll need a backup.

## How do my logins reach a new laptop?

| Manager | What you do on the new laptop |
| --- | --- |
| FactorSeal | [Pair with a trusted device](usage.md#pair-a-device). The devices exchange encrypted changes directly or through a relay. |
| 1Password | [Sign in to your account](https://support.1password.com/sync/). Your vaults sync automatically through 1Password. |
| Bitwarden | Sign in to [sync your vault](https://bitwarden.com/help/vault-sync/) through Bitwarden’s cloud or a server you run yourself. |
| KeePassXC | Copy or sync your [encrypted database](https://keepassxc.org/docs/KeePassXC_UserGuide) (`.kdbx`) with a tool of your choice, then open it in KeePassXC. |

## What if I lose every device?

- With **FactorSeal**, restore an [encrypted backup](usage.md#back-up) with
  its passphrase. A copy of the vault folder stays locked on a different
  device, even with the right password.
- With **1Password**, you can sign in with your account password and the
  Secret Key in your [Emergency Kit](https://support.1password.com/emergency-kit/).
  If you enabled two-factor authentication, you’ll still need it even with
  a [recovery code](https://support.1password.com/recovery-codes/).
- With **Bitwarden**, you can [log in](https://bitwarden.com/help/understand-log-in-vs-unlock/)
  with your master password and verify the new device by
  [email](https://bitwarden.com/help/new-device-verification/) or two-step
  login. If you’ve lost your two-step login device, use your
  [two-step recovery code](https://bitwarden.com/help/two-step-recovery-code/).
- With **KeePassXC**, open a copy of the database with the credentials you set
  up, including any key file or hardware key.

## How can a build tool get a token?

Say you want your package registry login on your phone and laptop, but the
token for publishing packages only on your laptop. In FactorSeal, save the
login as a personal item and the token as a [project secret](cli.md#store-a-secret).
Only the login syncs. **Back up vault** includes both.

If the build tool connects directly to FactorSeal, you can
[allow that program](architecture.md#program-access) to read `REGISTRY_TOKEN`
for an hour. When the hour ends, FactorSeal stops new reads. To invalidate a
copy the tool already received, revoke the token at the registry.

Other managers offer command-line tools too. 1Password’s
[`op run`](https://www.1password.dev/cli/reference/commands/run) passes secrets
to a command as environment variables. A script can read a saved value with
Bitwarden’s [`bw get`](https://bitwarden.com/help/cli/) or KeePassXC’s
[`keepassxc-cli show`](https://github.com/keepassxreboot/keepassxc/blob/develop/docs/man/keepassxc-cli.1.adoc).

## Trying FactorSeal

Start with a test login. Pair a second device and check that changes appear
on both. If you [import your logins](migrate.md), keep your current manager
until you’ve tested them.
