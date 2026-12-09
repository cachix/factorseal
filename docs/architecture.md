# How FactorSeal works

## Processes

Desktop is the window, and it never holds vault keys. When you unseal, it starts a
worker that owns the keys and the database. Programs talk to the worker over a
private socket, or a named pipe on Windows.

Two sandboxed helpers hold no vault keys. One checks incoming requests. The other
does all network work.

## Keys

```text
chip key + password ─> vault key ─┬─> index key     hides names
                                  ├─> document keys  one per save
                                  └─> signing key    ML-DSA-65
```

The security chip wraps a random 256-bit vault key. On Apple devices, the vault
key is a Keychain item that only this device can read. A password, stretched
with Argon2id, adds a second layer. Sealing wipes every key from memory.

On macOS 26 and later, the ML-DSA-65 signing key lives in the Secure Enclave.
The vault key only encrypts a reference to it.

Each save gets a fresh key and is encrypted with AES-256-GCM. One ML-DSA-65
signature covers all current documents, so a changed or missing one is caught.

## Files

| File | Contents |
| --- | --- |
| `factorseal.json` | Unseal methods, the public signing key and the chip-wrapped vault key |
| `factorseal.db` | Encrypted documents |
| `factorseal.lock` | Lets only one worker open the vault |
| `factorseal.sock` | The local socket on Linux and macOS, only while unsealed |

Names, websites and values exist only inside encrypted documents. Document IDs
are HMACs, so the database holds no names or values you can read.

## Program access

The operating system tells FactorSeal which user and process is calling.
FactorSeal hashes that program's file. A permission covers that exact file,
specific secrets and how long the permission lasts.

## Sync

Changes are encrypted with AES-256-GCM, wrapped for each paired device with
ML-KEM-768, and signed with ML-DSA-65. Devices connect through
[iroh](https://iroh.computer), directly or through a relay that sees only
ciphertext.

## Algorithms

| Purpose | Algorithm |
| --- | --- |
| Password stretching | Argon2id, 128 MiB, 3 passes |
| FIPS profile | PBKDF2-HMAC-SHA-256, 600,000 iterations |
| Vault key protection | TPM 2.0, Android Keystore, Apple Keychain |
| Documents | AES-256-GCM, fresh key per save |
| Hidden names | HMAC-SHA-256 |
| Signatures | ML-DSA-65 (FIPS 204) |
| Sync keys | ML-KEM-768 (FIPS 203) with HPKE |
| Program identity | SHA-256 |
| Backups | Argon2id and AES-256-GCM |
