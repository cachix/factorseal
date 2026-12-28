# FactorSeal for Android and iOS

The mobile vault uses Rust and GPUI CE, which runs on Android. Desktop uses the
original GPUI. They share the vault engine, icons, card artwork and IBM Plex
Sans. The phone views in `core/src/ui` call the vault directly.

## Using the vault

Create a vault on a phone with Android 10 or later and a hardware-backed
Keystore, or iOS 16 or later. Choose how to unlock it. If biometrics can unlock
the vault on their own, **Settings** under **Security** offers an automatic prompt on open. Cancel
the prompt to use another available method.

Tap **+** to add an item. Hold a vault row or tap its three dots for quick
actions. **Add field** offers unused fields for that item and nine custom
types. Tap a custom field’s type to change it. Tap **Save** to keep the edit.
**Undo** takes back a saved edit or a deletion for 10 seconds.
Websites and custom URLs on logins are both used for autofill.

**Settings** includes security, appearance, password generation, activity,
transfer and backup. Under **Appearance**, choose System, Light or Dark and
turn on **Reduce motion** to skip the unlock animation.

To pair a device, open **Devices** and scan the pairing code from Desktop, or
paste it.

On Android, choose **Settings** and **Set up autofill** to enable FactorSeal.
Chrome also needs **Autofill using another service** in its own settings.
Review the destination before sharing a login. **Fill once** leaves it
unlinked. **Fill and link** remembers that specific app or HTTPS origin.

The vault seals when you leave the app or the screen locks. Unsaved edits stay
in memory for 10 minutes and return after you unlock. They are lost if the
system closes the app.

Copied secrets expire after 30 seconds, so you can still paste them in another
app. Choose 10 seconds to 2 minutes under **Security** in **Settings**. Sealing the vault yourself or locking the screen clears them at once.
Android retries clipboard cleanup on return if background access was blocked.
See the [privacy policy](https://factorseal.dev/privacy/#android-and-ios).

## Android development

Gradle packages the Rust app. The Java sources under `androidApp/src/main/java`
adapt Android's activity, surface, input, biometric prompt, camera, document
picker, clipboard and autofill services. The autofill service and its private
activity run in a separate process with a short vault lease.

```console
$ devenv shell
$ ./gradlew :androidApp:assembleDebug -Pfactorseal.preview=true -Pfactorseal.abis=arm64-v8a
$ ./gradlew :androidApp:testDebugUnitTest :androidApp:lintDebug
$ cargo test --locked -p factorseal-mobile --features gpui
```

A debug build with `-Pfactorseal.preview=true` installs as **FactorSeal
Preview** with a separate app ID, vault and keys. Standard builds preserve
the original app ID and vault path. Upgrading requires the same signing key.
Uninstalling deletes the vault. A software emulator can exercise the UI but
cannot create a hardware-backed vault.

## iOS development

The Swift host handles UIKit lifecycle, privacy covers, file dialogs and
camera access. On a Mac with Xcode, XcodeGen and Rust's ARM64 device and
simulator targets, generate the project with `xcodegen --spec iosApp/project.yml`.
Open the FactorSeal scheme in `iosApp/FactorSeal.xcodeproj`. Xcode builds the
Rust library for the selected platform. The simulator check is
`scripts/ios-smoke.sh`.
