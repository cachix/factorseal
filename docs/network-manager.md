# Wi-Fi passwords on Linux

Desktop can keep your Wi-Fi passwords for NetworkManager. Find them under
**System integrations**, then **Wi-Fi passwords**.

It supports WPA2, WPA3 and enterprise Wi-Fi. It does not support WEP, VPNs or
wired 802.1X.

## Move your saved passwords

Choose **Move existing Wi-Fi passwords**. FactorSeal copies each password,
checks the copy, and only then removes the old one. Needs NetworkManager 1.44+.

## New networks

In your network settings, store the password for this user only. NetworkManager
then asks FactorSeal for it. If the vault is sealed, FactorSeal asks you to
unseal.

If your desktop runs its own Wi-Fi agent, turn it off so FactorSeal gets the
requests.
