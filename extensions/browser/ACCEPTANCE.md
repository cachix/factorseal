# Native browser acceptance

These checks require installed matching binaries, a physical test vault, and each
supported browser. Automated DOM/protocol tests do not replace this acceptance.

## Automated Chromium passkeys on Linux

Run from the repository root with Node 24 or newer and a Chromium executable.
CI uses the Chromium package pinned by `flake.lock`. The test creates temporary
browser profiles and native host registrations. It serves synthetic HTTPS pages
at `login.example.test` for registration and `accounts.example.test` for sign-in
after sync. Both request the RP ID `example.test`. The fixture grants detection
permission for the origin under test and checks both the origin and RP ID in
the Desktop approval request.

```sh
node extensions/browser/build.mjs
npm ci --prefix extensions/browser/tests --ignore-scripts
cargo build -p factorseal --all-features --bin factorseal-browser
export FACTORSEAL_CHROMIUM="$(command -v chromium)"
cargo test -p factorseal --lib --all-features chromium::chromium_passkey_lifecycle -- --ignored --nocapture
```

The test pairs the extension through the popup, runs the native host, and
verifies ML-DSA-44, ML-DSA-65 and ES384 responses with SimpleWebAuthn.
It drives Desktop approval decisions in Rust, unseals for each approval and
delivers encrypted sync packets between disposable vaults on one host. It checks
sign-in after sync, encrypted restore, replacement restore and individual
removal. A virtual Chromium authenticator handles native fallback cases.

After the setup above, run the Chromium lifecycle, vault restore and active
key sync tests with a physical TPM. These tests use disposable vaults.

```sh
cargo test --locked -p factorseal --lib --all-features -- --ignored --test-threads=1 \
  physical_tpm_chromium_passkey_lifecycle \
  physical_tpm_verifies_browser_passkeys_and_restore \
  physical_tpm_passkey_sync_transfers_only_active_keys
```

## Two NixOS guests with virtual TPMs

On x86-64 Linux with KVM, Nix, jq and the development shell, run from the
repository root. The test driver uses the locked nixpkgs and the local Cargo
build. Each guest gets two virtual CPUs and 3 GiB of RAM. The driver
isolates the guest disks, TPM state and shared directory for each run.

```sh
npm ci --prefix extensions/browser/tests --ignore-scripts
bash scripts/test-passkey-vms.sh
```

Each guest creates a vault on its own virtual TPM and pairs its own Chromium
profile. The test supplies direct peer addresses on the private network,
compares pairing codes and drives Desktop decisions in Rust. Pairing and
bidirectional personal sync run over the network. A shared test directory carries
the pairing details, login ID, public WebAuthn registrations and test signals.
The fixture gives its separate sync service a 20-minute idle timeout so it
can wait while the other guest drives Chromium on a slow host.
The receiver signs in with all three passkeys and removes ML-DSA-44. Both
guests reseal and reopen their vaults, check the password, verify native
fallback for the removed ID and sign in with the other two credentials.

Run the installed checks below separately for graphical approval, physical
hardware and peer discovery.

## Installed browser and Desktop checks

1. Serve `fixtures/login.html` on a controlled HTTPS origin and create a Personal
   Login with that exact origin and test username/password. Build/install using
   the README; verify the extension's profile fingerprint in Desktop when pairing.
2. Before granting site access, verify that **Fill this page** and **Save login
   from this page** work from the toolbar popup. Enable detection for the test
   hostname and reload. With the vault sealed, visit the page in the focused browser's active tab and
   choose the FactorSeal button in the username field. Confirm that the compact
   approval window opens above the current app, names the origin, and asks to
   unseal without claiming a match. Unseal, choose the account, and confirm the
   correct fields are filled without submission.
3. Repeat with an origin having no stored login. Unseal must still be offered.
   Afterward the page must show "No matching login found." with no fill approval
   or browser credential response.
4. Deny, press Escape, or close the browser approval window. Loading the page or
   changing its DOM must never open Desktop by itself. **Fill this page** in the
   popup should work. Pause the site and verify its field buttons and save
   questions disappear.
5. While unseal/approval is pending, navigate, close the tab, replace the form,
   switch tabs/windows, reseal, or disconnect the browser. No old request may fill
   a new document. Opening Desktop's own prompt must not falsely count as a tab
   switch.
6. Change a login after selection or revoke its pairing before release. The
   worker must reject release. Disconnect via Desktop Settings without the old
   extension present; reconnecting the revoked profile must fail.
7. Restart the browser, background component, native host, and Desktop separately.
   Pending secret responses must not replay. Stored profile pairing should survive;
   an expired session should require a fresh connection.
8. Exercise two browsers and multiple profiles; consent must never cross sessions.
   Test unsigned requests, oversized frames, another user's endpoint, and a bridge
   executable whose digest does not match the configured executable.
9. Inspect extension storage and diagnostics using test credentials. Only local
   pairing material and paused-site preferences should persist in the extension;
   passwords, filled values, and unlock factors must not appear in logs/storage.
10. Start Desktop twice and verify registration is unchanged; move/rebuild the app
    and verify the next startup refreshes its paths. No commands or extension-ID
    copying should be needed. Old configuration files containing disabled flags must
    not prevent registration or connection. Test first launch before vault creation:
    registration must not create the vault directory.
11. Repeat platform registration, upgrade, and uninstall on Linux, macOS, and
    Windows. Validate Nix wrappers separately. Record browser/OS/build revisions
    and results before making a release-support claim.
12. Submit the login and registration fixtures with new test credentials. Verify
    the page asks "Save this login in FactorSeal?" without opening Desktop, that
    **Not now** saves nothing, and that **Review in Desktop** opens Desktop naming the original
    origin and username with the password masked, saving only after approval.
    Confirm the new Personal Login appears without reopening Desktop and can
    subsequently be filled. Submitting a login FactorSeal just filled must not ask
    again. Repeat unchanged credentials: no duplicate. Change the password:
    explicitly update the correct account and retain its other fields. Change the
    record during review: the update must fail.
13. Exercise save navigation, denial, tab closure, pairing revocation, and expiry.
    Check that extension storage contains no submitted credentials. Mismatched
    confirmation, hidden fields, and cross-origin actions must not offer saves.
    Test **Save login from this page** and editing/retrying a failed submission.
14. Enter an unlocked vault with Firefox and Chromium installed. Verify each has
    its own pairing status and preview installation link. Pair one: only that
    browser's install action disappears. Pair multiple profiles, disconnect one,
    restart Desktop, and verify counts persist correctly. Reload an older paired
    extension to identify it without re-pairing. Browser host registration alone
    must not make an absent browser appear installed. Sealed vaults show no setup
    panel; all-paired vaults keep browser management available in Settings.
15. Verify Firefox describes credentials and site origins in the install
    consent. Decline optional technical data and verify pairing and fill still
    work. Verify both extensions are disabled in private windows, and that
    refusing, pausing, or revoking site access stops automatic capture.
16. Check that page scripts cannot reach the field buttons or notices, and that a
    page embedding field.html or notice.html itself cannot start a request.
17. Fill a verification code, a card and an identity from their own forms.
    Desktop must list exactly the requested fields and return only those. A
    field that already has a value must be left out of an identity request. Fill
    a two-line address into a single-line input: the lines must be separated by a
    comma. On Firefox, card and identity fills must first ask for their own
    permission.
18. Generate a password on the registration fixture. **Save and fill** must
    create the login and fill both password fields, **Fill only** must save
    nothing, and an existing account must never be updated. Submitting the form
    afterwards must not ask to save the same login again.
19. On a Chromium test origin with detection enabled, create and use ML-DSA-44
    and ML-DSA-65 passkeys against a WebAuthn verifier. Check Desktop names the
    expected origin, passkey domain and account and asks for fresh verification
    on each request. Register from `login.example.test` with `example.test` as
    the RP ID. Sign in from a second subdomain using that same RP ID and check
    that requesting the second hostname as RP ID offers no parent passkey.
    Reseal, reopen, and sign in again. Test discoverable sign-in, allow lists, and
    exclusions. Try a P-384-only site with explicit P-384 consent, then try
    ES256-only and **Use another provider** to exercise native fallback.
20. During a passkey request, deny, abort, navigate, switch tabs, pause the site,
    revoke pairing, and reseal in separate runs. Confirm each stops the request
    without opening another provider. Repeat with conditional mediation and a
    mismatched RP ID to confirm Chromium retains its native behavior.
21. Export an encrypted native backup from Desktop. Restore it to a disposable
    vault, pair the profile there, and sign in to the test website with the
    previously registered credential. Restore again with **Replace existing
    items** selected and confirm the same passkey still works.
22. On two physical devices with separate vaults and paired Chromium profiles,
    enable site detection and pair the two devices. Register two passkeys on
    the same Website Login on A. Keep the login open on both devices and
    verify that each registration appears automatically with the correct
    credential ID prefix. After sync, sign in with each on B against the
    original registration. Remove one passkey in Desktop on B, checking
    its ID prefix in the confirmation dialog. Wait for A
    to receive the change, then reseal and reopen it. Verify the removed ID
    falls back to the browser on both devices, the other ID signs in, and the
    login still has its password. Record both builds and browser versions.
