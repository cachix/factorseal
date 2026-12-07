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
{ lib, ... }:
{
  services.factorseal = {
    enable = true;
    mode = "desktop";
    users = [ "your-user" ];
  };

  services.gnome.gnome-keyring.enable = lib.mkForce false;
}
```

Turn off GNOME Keyring, because FactorSeal replaces it. Rebuild, then log out
and in again so your user joins the TPM group.

## First run

Open FactorSeal from your app menu and create your vault. After that, it
starts sealed in the tray each time you log in. When an app asks for a
password, FactorSeal asks you to unseal and shows which app is asking.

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
| `idleSeconds` | `300` | Seals the vault after this many seconds without use. |
| `maximumSeconds` | `28800` | Seals the vault this many seconds after you unseal it, even in use. |

The module turns on `security.tpm2` and `security.polkit` for you.
