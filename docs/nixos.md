# NixOS

The NixOS module sets up everything FactorSeal needs on Linux:

- Access to the TPM security chip for your user.
- FactorSeal as the system keyring, so apps that use libsecret ask FactorSeal
  for their passwords.
- Desktop in the tray when you log in.

## Add the module

Add FactorSeal to your flake inputs and import the module:

```nix
{
  inputs.factorseal.url = "github:cachix/factorseal";

  outputs = { nixpkgs, factorseal, ... }: {
    nixosConfigurations.your-host = nixpkgs.lib.nixosSystem {
      modules = [
        factorseal.nixosModules.factorseal
        ./configuration.nix
      ];
    };
  };
}
```

Then turn it on in `configuration.nix`:

```nix
{
  services.factorseal = {
    enable = true;
    mode = "desktop";
    users = [ "your-user" ];
  };
}
```

The module turns off GNOME Keyring, because FactorSeal replaces it. Rebuild,
then log out and in again so your user joins the TPM group.

## First run

Open FactorSeal from your app menu and create your vault. After that, it
starts sealed in the tray each time you log in. When an app asks for a
password, FactorSeal asks you to unseal and shows which app is asking.

## Sudo approvals

In Desktop mode the module installs the PAM rule and enrollment service by
default when sudo or sudo-rs is enabled. Each account keeps its usual sudo
authentication until it enrolls. Sudoers still controls which commands you
can run and how long sudo caches authentication.

For enrolled accounts the module places FactorSeal before built-in alternatives
such as fingerprint and systemd-homed authentication when those rules are
`sufficient`. Required factors and custom policy checks keep their place.
If a required check needs a password, or an earlier rule authenticates before
that check, the existing prompts still apply. For example, enabling Google
Authenticator for sudo can prompt for a password and OTP before Desktop.

Keep an independent administrator session available while testing. Once
enrolled, leave Desktop running. If the vault is sealed, a fresh sudo request
opens the unlock screen. Unlock the vault and approve the command within the
same 30-second request. A stopped Desktop, cancellation, denial or timeout
blocks fresh sudo authentication, even with the correct account password.

1. Unlock your vault in a trusted local desktop session with a polkit agent.
2. Open **Settings → Security → Enable sudo approvals**. Compare the fingerprint
   with the one in the administrator prompt before authenticating.
3. Run `sudo -k id -u`. Check the command in Desktop and choose **Approve**.
   The terminal should print `0` without asking for your password.

If interactive enrollment is enabled and Settings cannot check it, verify that
`factorseal-sudo-enrollment.service` is running and choose **Try again**.
This only refreshes the status. It never enrolls or replaces a key.

The service saves your vault's public key in `/var/lib/factorseal/sudo/<UID>.pub`.
On systems with an ephemeral root, persist the directory with a bind mount.
FactorSeal rejects symlinks in this path. To change vaults, choose **Replace
sudo key** and authenticate again.

To revoke enrollment, choose **Settings → Security → Disable sudo approvals**
and confirm the enrolled fingerprint in the administrator prompt. Desktop
clears the account's cached sudo credentials. If Desktop is unavailable,
an administrator can remove that account's file from an independent session.
Then run `sudo -K` as the affected user. To disable interactive enrollment
and ignore stored keys, set `services.factorseal.sudo.enrollment.enable = false;`
and rebuild.

Administrators can instead set `services.factorseal.sudo.publicKeys."1000"`
to the hex `public_signing_key` from `factorseal status` for UID 1000. This
setting takes precedence over interactive enrollment. When removing a managed
key, also remove any previous interactive key for that UID to prevent it from
taking effect again.

With interactive enrollment disabled, Settings shows the managed key status
or reports that approvals are disabled. The enrollment service is unnecessary
in either case. Restart Desktop after changing the enrollment mode so it picks
up the new launcher settings.

## Without Desktop

Set `mode = "agent"` to run the vault as a background service with no window.
Create the vault once, then unseal it in each session:

```console
$ factorseal init
$ factorseal-start
```

`factorseal-start` asks for your password in the terminal. Approve programs with
`factorseal permissions watch --prompt`.

## Options

| Option | Default | What it does |
| --- | --- | --- |
| `enable` | `false` | Installs FactorSeal. |
| `mode` | `"agent"` | `"desktop"` runs the app in the tray. `"agent"` runs a background service. |
| `users` | `[ ]` | Users who can reach the TPM. Add yourself. |
| `desktop.autostart` | `true` | Starts Desktop in the tray when you log in. |
| `sudo.enrollment.enable` | Desktop with sudo or sudo-rs | Allows enrollment in Settings and uses enrolled keys. |
| `sudo.publicKeys` | `{ }` | Maps numeric UIDs to vault public signing keys managed by NixOS. |
| `idleSeconds` | `300` | Seals the vault after this many seconds without use. |
| `maximumSeconds` | `28800` | Seals the vault this many seconds after you unseal it, even in use. |

The module turns on `security.tpm2` and `security.polkit` for you.
