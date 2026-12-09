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
