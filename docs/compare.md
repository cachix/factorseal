# Compare password managers

FactorSeal syncs logins between your own devices without an account.
1Password and Bitwarden let you share vaults with other people through
separate accounts. KeePassXC gives you an encrypted file you can store
and sync yourself.

## What’s free, and who can I share with?

| Manager | Personal use | Sharing with other people |
| --- | --- | --- |
| FactorSeal | Free | Personal sync only. There’s no shared family vault. |
| 1Password | [Subscription](https://1password.com/pricing/personal) | With Families, choose who can use each [shared vault](https://support.1password.com/create-share-vaults/). |
| Bitwarden | [Free or Premium](https://bitwarden.com/help/password-manager-plans/) | Two people can share a vault for free. Families covers six people. |
| KeePassXC | [Free](https://keepassxc.org/) | [KeeShare](https://keepassxc.org/docs/KeePassXC_UserGuide#_database_sharing_with_keeshare) syncs selected entries through a file you share. |

Only pair devices you trust with **all your personal items**. Pairing a
housemate’s phone to share a streaming login would also give them your
email password if you keep it in the same personal vault.

## How do I sign in to websites?

| Manager | Filling passwords on a computer | Website passkeys |
| --- | --- | --- |
| FactorSeal | Approve each [fill request](../extensions/browser/README.md) in Desktop. | [Chromium preview](../extensions/browser/README.md#website-passkeys) with a matching Desktop build. |
| 1Password | Pick a login in the [browser prompt](https://support.1password.com/getting-started-browser/). | [Browser extension](https://support.1password.com/save-use-passkeys/), [iOS](https://support.1password.com/ios-autofill/) and [Android](https://support.1password.com/android-autofill/). |
| Bitwarden | Use the [extension menu or a shortcut](https://bitwarden.com/help/auto-fill-browser/). | [Browser extension, mobile and desktop apps](https://bitwarden.com/help/storing-passkeys/). |
| KeePassXC | Connect [KeePassXC-Browser](https://keepassxc.org/docs/KeePassXC_UserGuide#_browser_integration) to an unlocked database. | Turn on [passkeys](https://keepassxc.org/docs/KeePassXC_UserGuide#_browser_passkey_support) in the extension. |

When a site asks for a passkey type FactorSeal doesn’t support, such as
ES256, your browser handles the request. Check which provider saves the
passkey before you sign in on another device.

**On your phone**, [FactorSeal](../factorseal-mobile/README.md),
[1Password](https://support.1password.com/sync/) and
[Bitwarden](https://bitwarden.com/download/) have Android and iOS apps.
For KeePassXC, use a [compatible mobile app](https://keepassxc.org/docs/)
to open the same database. Mobile features depend on the app you choose.

**For one-time codes**, FactorSeal Desktop, [1Password](https://support.1password.com/one-time-passwords/)
and [KeePassXC](https://keepassxc.org/docs/KeePassXC_UserGuide#_adding_totp_to_an_entry)
can generate codes from a saved login. Bitwarden lets free accounts store
the setup key. [Generating codes inside the vault](https://bitwarden.com/help/integrated-authenticator/)
requires Premium or a paid shared plan.

## How do my logins reach a new laptop?

| Manager | Setup on the new laptop | Role of hardware |
| --- | --- | --- |
| FactorSeal | [Pair with a trusted device](usage.md#pair-a-device). Encrypted changes travel directly or through a relay. | The device’s [security chip](../README.md#requirements) protects its vault key. |
| 1Password | [Sign in](https://support.1password.com/sync/) to sync through 1Password. | An optional [security key](https://support.1password.com/security-key/) can verify account sign-in. |
| Bitwarden | [Sync through Bitwarden’s cloud or your own server](https://bitwarden.com/help/vault-sync/). | An optional [security key](https://bitwarden.com/help/setup-two-step-login-fido/) can verify account sign-in. |
| KeePassXC | Copy or sync your [encrypted database](https://keepassxc.org/docs/KeePassXC_UserGuide#_storing_your_database) (`.kdbx`). | You can require a [hardware key](https://keepassxc.org/docs/KeePassXC_UserGuide#_database_settings) to open the file. |

FactorSeal requires TPM 2.0 on Linux and Windows. On a Mac, you need a
Secure Enclave and macOS 26 or later. Each device protects its own
[vault key](architecture.md#keys), so a copied vault folder stays locked on
another laptop even with the right password.

## What if I lose every device?

- With **FactorSeal**, restore an [encrypted backup](usage.md#back-up) with
  its passphrase. Without both, there’s no way to recover the vault.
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

## How can I use secrets from the terminal?

| Manager | Read a secret | SSH |
| --- | --- | --- |
| FactorSeal | [`factorseal get`](cli.md#store-a-secret) reads a project secret. | Stores keys. No SSH agent integration yet. |
| 1Password | [`op run`](https://www.1password.dev/cli/reference/commands/run) passes secrets to a command as environment variables. | Includes an [SSH agent](https://www.1password.dev/ssh/agent). |
| Bitwarden | [`bw get`](https://bitwarden.com/help/cli/) reads a saved value. | [Desktop can act as an SSH agent](https://bitwarden.com/help/ssh-agent/). |
| KeePassXC | [`keepassxc-cli show`](https://github.com/keepassxreboot/keepassxc/blob/develop/docs/man/keepassxc-cli.1.adoc) reads an entry. | [Loads keys into an existing agent](https://keepassxc.org/docs/KeePassXC_UserGuide#_ssh_agent_integration). |

Say you want your package registry login on your phone and laptop, but the
token for publishing packages only on your laptop. In FactorSeal, save the
login as a personal item and the token as a [project secret](cli.md#store-a-secret).
Only the login syncs. **Back up vault** includes both.

If the build tool connects directly to FactorSeal, you can
[allow that program](architecture.md#program-access) to read `REGISTRY_TOKEN`
for an hour. When the hour ends, FactorSeal stops new reads. To invalidate a
copy the tool already received, revoke the token at the registry.

## Can I inspect the source and security reviews?

| Manager | Source code | Security reviews |
| --- | --- | --- |
| FactorSeal | [Apache 2.0](../LICENSE) | [Internal review](../security/review.md). No published independent audit yet. |
| 1Password | [Proprietary apps](https://1password.com/legal/terms-of-service) and [public libraries](https://github.com/1Password) | [Independent assessments](https://support.1password.com/security-assessments/) and reports through the Trust Center. |
| Bitwarden | [Public source](https://bitwarden.com/open-source/) with [multiple licenses](https://github.com/bitwarden/clients) | [Third-party reports](https://bitwarden.com/help/is-bitwarden-audited/) cover individual components, including the browser extension. |
| KeePassXC | [GPLv3](https://keepassxc.org/) | [Independent reviews](https://keepassxc.org/audits/) include specific desktop versions and builds. |

Check the version and component each report covers. A review of KeePassXC
on Windows doesn’t cover the mobile app you choose to open the same file.

## Trying FactorSeal

Start with a test login. Pair a second device and check that changes appear
on both. If you [import your logins](migrate.md), keep your current manager
until you’ve tested them.
