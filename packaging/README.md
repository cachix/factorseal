# Packaging

| Command | Builds |
| --- | --- |
| `build-unix.sh linux` | Tarball with the binaries and a systemd user unit |
| `build-unix.sh macos` | The app, signed when `FACTORSEAL_MACOS_DEVELOPMENT_TEAM` is set, and an unsigned `.pkg` |
| `build-windows.ps1` | ZIP, signed with `-SigningCertificateThumbprint` and `-TimestampUrl` |
| `build-windows-msix.ps1` | MSIX for the Microsoft Store |

Every package must ship `factorseal`, `factorseal-parser`, `factorseal-network`
and `factorseal-browser` from one build. Desktop, where a package includes it,
comes from that same build.

## NixOS

```nix
{
  imports = [ factorseal.nixosModules.factorseal ];

  services.factorseal = {
    enable = true;
    mode = "desktop";
    users = [ "your-user" ];
    desktop.autostart = true;
  };

  services.gnome.gnome-keyring.enable = lib.mkForce false;
}
```

`mode = "agent"` runs the vault as a systemd user service instead of Desktop.
Turn off GNOME Keyring, because FactorSeal is the system keyring in both modes.

## Running without Desktop

`factorseal agent` needs your password, if the vault uses one, when it unseals.
It reads it from `--password-file`, from an `--askpass` helper, or from the
terminal. On Linux, `factorseal-start` starts the service and asks for the
password.

The Linux tarball's systemd unit expects the binaries in `/usr/local/bin`.

## Microsoft Store

```powershell
.\packaging\build-windows-msix.ps1 `
  -IdentityName 'FROM_PARTNER_CENTER' `
  -Publisher 'FROM_PARTNER_CENTER' `
  -PublisherDisplayName 'FROM_PARTNER_CENTER'
```

Submit the unsigned MSIX. The Store signs it. A `v` tag runs the same build in
CI when the `FACTORSEAL_STORE_*` repository variables are set.
