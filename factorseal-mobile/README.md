# FactorSeal for Android and iOS

Keeps your personal secrets on your phone and syncs them with Desktop. Needs
Android 10+ with a hardware-backed Keystore, or iOS 16+.

To pair, open **Devices** and scan the code from Desktop.

On Android, turn on autofill under **Settings**, then **Security**, then
**Autofill**.

## Security

The Android Keystore wraps the vault key. On iOS, the key is a Keychain item
that only your device can read. The vault seals when the screen locks. Copied
secrets clear after 30 seconds. See the
[privacy policy](https://factorseal.dev/privacy/#android-and-ios).

## Build for Android

```console
$ devenv shell
$ ./gradlew :androidApp:installDebug -Pfactorseal.abis=arm64-v8a
$ ./gradlew :shared:testAndroidHostTest
$ cargo test -p factorseal-mobile
```

The emulator has no hardware Keystore and cannot create a vault. Use a real
phone.

## Build for iOS

Needs a Mac with Xcode, JDK 21, XcodeGen and the Rust iOS targets.

```console
$ ./scripts/build-ios-core.sh
$ xcodegen --spec iosApp/project.yml
$ open iosApp/FactorSeal.xcodeproj
```
