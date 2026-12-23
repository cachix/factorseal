import AVFoundation
import UIKit

final class Scanner: UIViewController, AVCaptureMetadataOutputObjectsDelegate {
    private let camera = AVCaptureSession()
    private let queue = DispatchQueue(label: "com.cachix.factorseal.camera")
    private lazy var preview = AVCaptureVideoPreviewLayer(session: camera)
    private var active = false

    static func open() {
        let scanner = UINavigationController(rootViewController: Scanner())
        if !Host.shared.present(scanner) { factorseal_gpui_scanned(nil, 0) }
    }

    override func viewDidLoad() {
        super.viewDidLoad()
        title = "Scan QR code"
        navigationItem.leftBarButtonItem = UIBarButtonItem(systemItem: .cancel, primaryAction: UIAction { [weak self] _ in
            self?.dismiss(animated: true)
        })
        view.backgroundColor = .black
        preview.videoGravity = .resizeAspectFill
        view.layer.addSublayer(preview)
    }

    override func viewDidLayoutSubviews() {
        super.viewDidLayoutSubviews()
        preview.frame = view.bounds
    }

    override func viewDidAppear(_ animated: Bool) {
        super.viewDidAppear(animated)
        active = true
        AVCaptureDevice.requestAccess(for: .video) { [weak self] granted in
            DispatchQueue.main.async {
                guard let self, self.active, let navigation = self.navigationController,
                      Host.shared.isPresenting(navigation) else { return }
                if !granted || !self.start() { self.finish(nil) }
            }
        }
    }

    private func start() -> Bool {
        let output = AVCaptureMetadataOutput()
        guard let device = AVCaptureDevice.default(for: .video),
              let input = try? AVCaptureDeviceInput(device: device),
              camera.canAddInput(input) else { return false }
        camera.addInput(input)
        guard camera.canAddOutput(output) else { return false }
        camera.addOutput(output)
        guard output.availableMetadataObjectTypes.contains(.qr) else { return false }
        output.setMetadataObjectsDelegate(self, queue: .main)
        output.metadataObjectTypes = [.qr]
        queue.async { [camera] in camera.startRunning() }
        return true
    }

    override func viewWillDisappear(_ animated: Bool) {
        super.viewWillDisappear(animated)
        active = false
        queue.async { [camera] in camera.stopRunning() }
    }

    func metadataOutput(_ output: AVCaptureMetadataOutput, didOutput objects: [AVMetadataObject], from connection: AVCaptureConnection) {
        guard active, let navigation = navigationController, Host.shared.isPresenting(navigation),
              let code = objects.first as? AVMetadataMachineReadableCodeObject,
              let value = code.stringValue else { return }
        finish(value)
    }

    private func finish(_ value: String?) {
        active = false
        dismiss(animated: true)
        guard var text = value else {
            factorseal_gpui_scanned(nil, 0)
            return
        }
        text.withUTF8 { factorseal_gpui_scanned($0.baseAddress, $0.count) }
    }
}
