# FactorSeal browser extension privacy policy

Last updated 23 December 2026.

The extension sends requests to FactorSeal Desktop on your computer, not
to FactorSeal servers, advertisers or analytics services. **A website can
read values as soon as they're filled**, even if you never submit the form.

## What Desktop receives

- **Fill:** The extension sends the site's origin (scheme, host and port)
  and a random ID for the page, not its path or query string. For individual
  fields it also sends the requested field types. Desktop returns only the
  values you approve.
  For verification codes, it returns the code, not the setup key.
- **Generate a password:** The extension also sends any detected password
  length limits and, on supported sign-up forms, the username or email
  you entered. Desktop can save the new login if you choose **Save and fill**.
- **Save a login:** When you request a save, the extension sends the site's
  origin, username and password to Desktop for review. Approved saves go
  into your encrypted vault and sync to your paired devices if sync is on.
- **Use a passkey:** When an enabled site in Chromium asks for a passkey,
  the extension sends the site, passkey domain, challenge and account or
  credential identifiers. Desktop returns the public registration or signed
  response. The private key stays in your vault and syncs to your paired
  devices if sync is on.

## Site access and browser storage

With **Enable on this site**, the extension checks forms for supported
fields. After you submit a login, it can hold the username and password
in memory for up to two minutes to offer a save. It doesn't send that
login to Desktop just because you submitted it.

The browser profile stores the pairing key, pairing status and sites you
paused. Desktop keeps the profile's public key and, when available, the
browser name. You can disconnect a profile in Desktop or in the extension.

In Firefox, sharing the browser name requires permission for technical
data. Card and identity fills each require a separate permission. Granting
one doesn't approve a fill.

FactorSeal follows the
[Chrome Web Store User Data Policy](https://developer.chrome.com/docs/webstore/program-policies/policies#protecting_user_privacy),
including the Limited Use requirements. Ask privacy questions on the
[issue tracker](https://github.com/cachix/factorseal/issues).
