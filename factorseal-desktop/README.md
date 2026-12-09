# FactorSeal Desktop

The FactorSeal app for Linux, macOS and Windows. It runs the vault that your
programs, browser and phone talk to.

```console
$ factorseal desktop
$ factorseal desktop --background
```

`--background` starts in the tray.

## Linux

Desktop is your system keyring. When a program asks for a secret, a popup shows
the program and its folder. Allow it for an hour or until you revoke it.

It can also keep your [Wi-Fi passwords](../docs/network-manager.md).

## Crash reports

Release builds send crash reports to Sentry. They never include secrets,
vault contents or host names. Turn them off under **Settings**, then
**Diagnostics**.
