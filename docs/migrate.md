# Switch from another password manager

## 1. Export from your old manager

| Manager | How to export |
| --- | --- |
| Bitwarden | **Export vault**, format `.json`, not the encrypted one |
| 1Password | **File**, then **Export**, format 1PUX |
| KeePass | **File**, then **Export**, format KeePass CSV (1.x) |
| KeePassXC | **Database**, then **Export**, CSV file |

1Password can also export CSV, but 1PUX keeps more, like sections and files.

## 2. Import into FactorSeal

1. Open **Transfer credentials** and choose **Import credentials**.
2. Pick the file. FactorSeal shows how many items it found.
3. Choose **Import**.

Existing items stay as they are unless you turn on **Replace existing items**.

## 3. Clean up

The export file is not encrypted. Delete it once the import is done.

Keep your old manager until you have checked your important logins.

## Good to know

- Passkeys come along as saved data, but you cannot sign in with them yet.
- 1Password files become separate document items.
- From the command line, use `factorseal import` with `--format`. See
  [Command line](cli.md).
