# FactorSeal browser extension

Fills and saves website logins. You approve each one in Desktop. The extension
never sees your vault.

Works in Firefox 140+ and Chrome, Chromium and Edge 137+, with Desktop on the
same computer. Chrome 137+ users can install
[FactorSeal from the Chrome Web Store](https://chromewebstore.google.com/detail/factorseal/dpfkfmddmpbpnkhbmdaaoleiackehgjb).

## Set up

1. Start Desktop once. It registers itself with your browsers.
2. Install the extension.
3. Open it, choose **Pair with Desktop** and approve in Desktop.

## Use

- **Fill this page** fills a login for the current site.
- **Save login from this page** saves what you typed.
- **Enable detection on this site** adds field buttons and offers to save
  after you log in.

Logins only fill on the exact address they were saved for. The extension never
submits a form.

## Limits

- HTTPS pages only, not frames or private windows.
- The page can read a login once it is filled.
- The pairing key lives in the browser profile, not in the security chip.

## Development

```console
$ devenv shell cargo build --workspace --all-features --bins
$ devenv shell node extensions/browser/build.mjs
$ devenv shell node --test extensions/browser/*.test.mjs
```

Load `extensions/browser/dist/firefox/manifest.json` in Firefox under
`about:debugging`, or `extensions/browser/dist/chromium` as an unpacked
extension. `build.mjs --store` makes the store ZIPs.

## Privacy policy

Read the [privacy policy](https://factorseal.dev/privacy/#browser-extension).

## Website passkeys

With matching Chromium and Desktop builds, pair the profile, enable detection
for an HTTPS site, and reload the page. Start creating a passkey or signing in
from the website. Desktop displays the site and account and asks you to verify
with a configured vault unlock method for that request.

FactorSeal picks the first ML-DSA-44 (`-48`) or ML-DSA-65 (`-49`) algorithm in
the site's list. If the site offers P-384 (`-35` or `-51`) and no supported
ML-DSA algorithm, **Create P-384 passkey** explicitly approves classical ECDSA
for that registration. Requests
that offer only unsupported algorithms, including ES256, use the browser's
provider. **Use another provider** also returns control to the browser. Denying
or canceling a pending request ends it.

The vault worker keeps the private key and sends the browser the public
registration or signed assertion. FactorSeal stores the passkey on a Website
Login. Personal sync carries active passkeys to paired devices. Encrypted
native backups can restore them to another vault. Pair your browser on the destination and use
the website's usual sign-in flow.
[Backup and restore](../../docs/usage.md#back-up) · [Personal sync](../../docs/usage.md#pair-a-device)

FactorSeal reports backup eligibility. It keeps the WebAuthn backup-state flag
clear because the vault cannot confirm that another copy is still available.
[WebAuthn credential backup state](https://www.w3.org/TR/2026/REC-webauthn-3-20260825/#sctn-credential-backup)

This preview supports explicit WebAuthn calls in top-level Chromium HTTPS pages.
The passkey domain (RP ID) can be the page hostname or a parent domain.
For example, `login.example.com` can request a passkey for `example.com`.
Desktop shows both the requesting site and the passkey domain. FactorSeal
rejects public suffixes such as `co.uk` and `github.io`. Conditional autofill,
frames, and additional WebAuthn extensions use the browser's normal flow.
