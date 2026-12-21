# FactorSeal browser extension privacy policy

Last updated 21 December 2026.

The extension talks only to FactorSeal Desktop on your computer. It sends
nothing to FactorSeal, advertisers or analytics services.

- To pair, it sends Desktop a public key for this browser profile.
- To fill, it sends the site's address. Desktop returns the login you approve.
- To save, it sends the address, username and password. Desktop stores them in
  your encrypted vault, and sync sends them to your paired devices.
- For a passkey request on an enabled Chromium site, the extension sends
  Desktop the site, passkey domain, challenge and account or credential
  identifiers. Desktop returns the public registration or signed response.
  Your vault stores the private key and syncs it to your paired devices.
- On sites where you enable detection, it reads the login form. After you
  submit, it keeps the login in memory for up to two minutes to offer saving.
- The browser profile stores the pairing key and the sites you paused.
  Removing the extension clears them.
- Desktop keeps the list of paired browsers. Disconnect one in Desktop or in
  the extension.
- Firefox shares its browser name with Desktop only if you allow technical
  data.

FactorSeal follows the
[Chrome Web Store User Data Policy](https://developer.chrome.com/docs/webstore/program-policies/policies#protecting_user_privacy),
including the Limited Use requirements. Ask privacy questions on the
[issue tracker](https://github.com/cachix/factorseal/issues).
