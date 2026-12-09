# Command line

| Command | What it does |
| --- | --- |
| `factorseal init` | Create a vault |
| `factorseal agent` | Run the vault without Desktop |
| `factorseal desktop` | Open Desktop |
| `factorseal status` | Show whether the vault exists and is running |
| `factorseal seal` | Seal the vault now |
| `factorseal set` | Store a secret |
| `factorseal get` | Print a secret |
| `factorseal delete` | Remove a secret |
| `factorseal projects` | List projects, without values |
| `factorseal list` | List the secrets in a project, without values |
| `factorseal history` | Show what changed in a project, without values |
| `factorseal export` | Save a backup or a password manager file |
| `factorseal import` | Restore a backup or import a password manager file |
| `factorseal permissions` | List, approve, deny and revoke program access |
| `factorseal grant-cli` | Keep access after you update `factorseal` |
| `factorseal diagnostics` | Export logs for a bug report |
| `factorseal completions` | Print shell completions |
| `factorseal destroy` | Delete the vault for good |

Run `factorseal <command> --help` for every option.

## Store a secret

```console
$ factorseal set --project my-app github --field token
$ factorseal get --project my-app github --field token
```

## Back up and restore

```console
$ factorseal export backup.factorseal
$ factorseal import backup.factorseal
```

`--format` also takes `bitwarden-json`, `1password-csv`, `keepass-csv`,
`1password-1pux` and `cxf-age`.

With `cxf-age`, you can use a passphrase or age's native post-quantum
ML-KEM-768 + X25519 keys. Both modes use age's standard 128-bit file key.
Passphrase mode uses scrypt and depends on the strength of the passphrase.
See the [age post-quantum guidance](https://age-encryption.org/pq-warning).

## Approve programs

```console
$ factorseal permissions watch --prompt
```

## After an update

A new `factorseal` binary needs access again. Stop the vault, then run:

```console
$ factorseal grant-cli
```

## Unseal methods

`factorseal init --unlock password,biometric` needs both. Repeat `--unlock` to
accept either one.
