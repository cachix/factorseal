# FactorSeal browser extension

Fill logins, verification codes, cards and contact details. You choose the
item in FactorSeal Desktop. The extension receives only the approved values,
not a list of your vault items.

Works in Firefox 140+ and Chrome, Chromium and Edge 137+, with Desktop on the
same computer. Chrome 137+ users can install
[FactorSeal from the Chrome Web Store](https://chromewebstore.google.com/detail/factorseal/dpfkfmddmpbpnkhbmdaaoleiackehgjb).

## Set up

1. Start Desktop once. It registers itself with your browsers.
2. Install the extension.
3. Open the extension and choose **Pair with Desktop**. Check that the
   profile keys match before approving in Desktop.

## Use

Select a field and press **Alt+L**, or open the extension and choose what
to fill. Check the site in Desktop and choose **Fill once**. FactorSeal
doesn't submit the form.

- **Sign in.** If the site asks for a username, password or verification
  code in separate steps, request each one when it appears. You can fill a
  verification code from a login that has no saved password.
- **Create an account.** Enter your email or username first. On supported
  sign-up forms, open the generator from the new password field. Choose
  **Save and fill** to create a login or **Fill only** to leave it unsaved.
- **Check out.** Use **Fill identity** for contact details and **Fill card**
  for payment. FactorSeal skips contact fields you've filled. Clear the
  card fields before switching cards.

Choose **Enable on this site** to add field buttons and get save offers
after signing in. Turn off **Field buttons and save offers** to go back to
manual fills.

To save a login yourself, choose **Save login** or, under
**Browser profile**, **Save login from this page**. Desktop asks before
replacing a password.

## Limits

- Only visible inputs in supported HTTPS forms, not embedded frames or
  private windows. If a field button doesn't fit, use the extension menu.
- If a form asks for several login or card fields together, keep all of
  them in view so FactorSeal can check them before filling.
- Logins and codes require a saved HTTPS address with the same host and port.
  Check the destination before sharing a card or contact details.
- The page can read filled values even before you submit.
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
