# Security

Report vulnerabilities to [security@cachix.org](mailto:security@cachix.org), not
in a public issue.

## What it protects against

- A copied vault. It only opens with the security chip in your device.
- A stolen device. The vault stays sealed without your password or biometrics.
- Tampering. Every save is signed with ML-DSA-65, so changes are caught.
- Programs you did not approve. They get nothing.
- Quantum attacks on your data. Documents use AES-256-GCM, and sync uses
  ML-KEM-768 and ML-DSA-65. Browser pairing, Windows Hello and Apple's Keychain
  still use classical cryptography.

## What it does not protect against

- Malware running as you. It can pose as a program you approved. FactorSeal
  checks the program file after it connects, so a process can connect first and
  then turn into a granted program.
- Apps on the Linux Secret Service. They share one keyring for your session,
  with no separate grant per app.
- Permission managers. They can export the vault, so their grant reaches every
  item.
- Deleting a vault. On Linux, and on Windows without Windows Hello, an old copy
  of the vault folder still opens on the same device with your password.
- Database crashes. The database is a pre-release Turso build. Signatures catch
  a broken write but cannot repair it.
- FIPS validation. The FIPS profile uses approved algorithms, but FactorSeal has
  no FIPS 140-3 certificate.
- An old copy of the whole vault folder. Restoring it is not detected.
- Item history. Old passwords stay in encrypted history and sync to new
  devices.
- Website icons. Desktop sends each site's host name to DuckDuckGo. Turn off
  **Show website icons** in Settings to stop this.
- Biometrics alone. A fingerprint change or chip reset can lock you out. Keep a
  password, a paired device or a backup.

[How it works](docs/architecture.md) has the details.
