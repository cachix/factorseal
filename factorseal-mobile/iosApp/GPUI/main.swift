import LocalAuthentication
import UIKit
import UniformTypeIdentifiers

// GPUI owns UIApplicationMain and the scene delegate. Observe the same scene to
// keep secrets covered while UIKit takes snapshots and GPUI resumes rendering.
final class Host: NSObject {
    static let shared = Host()
    private var shield: UIWindow?
    private var awaitingLock = false
    private var enteringForeground = true
    private var refresh: CADisplayLink?
    private weak var panel: UIViewController?
    let files = Documents()
    var copiedChange: Int?

    func clearClipboard() {
        guard let change = copiedChange else { return }
        copiedChange = nil
        if UIPasteboard.general.changeCount == change {
            UIPasteboard.general.items = []
        }
    }

    func observe() {
        let center = NotificationCenter.default
        center.addObserver(self, selector: #selector(cover), name: UIScene.willDeactivateNotification, object: nil)
        center.addObserver(self, selector: #selector(background), name: UIScene.didEnterBackgroundNotification, object: nil)
        center.addObserver(self, selector: #selector(lock), name: UIApplication.protectedDataWillBecomeUnavailableNotification, object: nil)
        center.addObserver(self, selector: #selector(activate), name: UIScene.didActivateNotification, object: nil)
        center.addObserver(self, selector: #selector(activate), name: UIApplication.protectedDataDidBecomeAvailableNotification, object: nil)
    }

    private var scene: UIWindowScene? {
        UIApplication.shared.connectedScenes.compactMap { $0 as? UIWindowScene }.first
    }

    @objc private func cover(_ notification: Notification) {
        refresh?.invalidate()
        refresh = nil
        guard let scene, shield?.windowScene !== scene else { return }
        let window = UIWindow(windowScene: scene)
        window.windowLevel = UIWindow.Level(rawValue: UIWindow.Level.alert.rawValue + 1)
        window.rootViewController = UIViewController()
        window.rootViewController?.view.backgroundColor = .systemBackground
        window.rootViewController?.view.accessibilityViewIsModal = true
        window.isHidden = false
        shield = window
    }

    @objc private func lock(_ notification: Notification) {
        coverUntilLocked(notification)
        factorseal_gpui_lock()
    }

    // A copied password must survive the switch to the app it is meant for.
    // The pasteboard drops it when its time is up.
    @objc private func background(_ notification: Notification) {
        coverUntilLocked(notification)
        factorseal_gpui_background()
    }

    private func coverUntilLocked(_ notification: Notification) {
        cover(notification)
        awaitingLock = true
        enteringForeground = true
        dismissPanel()
        files.cancel()
    }

    private func dismissPanel() {
        panel?.dismiss(animated: false)
        panel = nil
    }

    // A vault that seals itself must not leave its export on screen.
    func cancelRequests() {
        guard panel != nil else { return }
        dismissPanel()
        files.cancel()
    }

    @objc private func activate(_ notification: Notification) {
        if enteringForeground, scene?.activationState == .foregroundActive, UIApplication.shared.isProtectedDataAvailable {
            enteringForeground = false
            factorseal_gpui_foreground()
        }
        guard refresh == nil, shield != nil else { return }
        let link = CADisplayLink(target: self, selector: #selector(reveal))
        link.add(to: .main, forMode: .common)
        refresh = link
    }

    @objc private func reveal(_ link: CADisplayLink) {
        guard scene?.activationState == .foregroundActive,
              UIApplication.shared.isProtectedDataAvailable else { return }
        if awaitingLock {
            // Wait one display interval after the locked frame is submitted.
            if factorseal_gpui_locked_frame_ready() { awaitingLock = false }
            return
        }
        shield?.isHidden = true
        shield = nil
        link.invalidate()
        refresh = nil
    }

    func present(_ controller: UIViewController) -> Bool {
        guard shield == nil, scene?.activationState == .foregroundActive,
              let root = scene?.windows.first(where: { $0.isKeyWindow })?.rootViewController,
              root.presentedViewController == nil else { return false }
        controller.modalPresentationStyle = .fullScreen
        panel = controller
        root.present(controller, animated: true)
        return true
    }

    func isPresenting(_ controller: UIViewController) -> Bool {
        panel === controller && !awaitingLock
    }
}

let callbacks = GPUIHost(
    copyText: { bytes, count, seconds in
        guard Thread.isMainThread else { return false }
        let text = String(decoding: UnsafeBufferPointer(start: bytes, count: count), as: UTF8.self)
        UIPasteboard.general.setItems(
            [[UTType.utf8PlainText.identifier: text]],
            options: [.localOnly: true, .expirationDate: Date(timeIntervalSinceNow: TimeInterval(seconds))]
        )
        Host.shared.copiedChange = UIPasteboard.general.changeCount
        return true
    },
    clearClipboard: {
        if Thread.isMainThread {
            Host.shared.clearClipboard()
        } else {
            DispatchQueue.main.async { Host.shared.clearClipboard() }
        }
    },
    openWebsite: { bytes, count in
        let text = String(decoding: UnsafeBufferPointer(start: bytes, count: count), as: UTF8.self)
        guard Thread.isMainThread, let url = URL(string: text), url.scheme == "https",
              url.host != nil, url.user == nil, url.password == nil else { return false }
        UIApplication.shared.open(url)
        return true
    },
    scan: { Scanner.open() },
    pickFile: { Host.shared.files.open() },
    saveFile: { name, nameLength, data, length in
        guard Thread.isMainThread else { return false }
        let filename = String(decoding: UnsafeBufferPointer(start: name, count: nameLength), as: UTF8.self)
        return Host.shared.files.save(filename, bytes: data, count: length)
    },
    cancelRequests: {
        if Thread.isMainThread {
            Host.shared.cancelRequests()
        } else {
            DispatchQueue.main.async { Host.shared.cancelRequests() }
        }
    },
    biometricAvailable: {
        LAContext().canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: nil)
    },
    holdFeedback: {
        guard Thread.isMainThread else { return }
        UIImpactFeedbackGenerator(style: .medium).impactOccurred()
    }
)

let manager = FileManager.default
let support = try manager.url(for: .applicationSupportDirectory, in: .userDomainMask, appropriateFor: nil, create: true)
var directory = support.appendingPathComponent("factorseal", isDirectory: true)
try manager.createDirectory(at: directory, withIntermediateDirectories: true)
var resources = URLResourceValues()
resources.isExcludedFromBackup = true
try directory.setResourceValues(resources)
Host.shared.observe()
directory.path.withCString { path in
    UIDevice.current.name.withCString { name in factorseal_gpui_run(path, name, callbacks) }
}
