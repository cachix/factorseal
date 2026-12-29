import UIKit
import UniformTypeIdentifiers

final class Documents: NSObject, UIDocumentPickerDelegate {
    private let staging = FileManager.default.temporaryDirectory.appendingPathComponent("FactorSealExport", isDirectory: true)
    private var picker: UIDocumentPickerViewController?
    private var exporting = false
    private var reading: NSFileCoordinator?

    override init() {
        super.init()
        // A terminated process may have left a protected export behind.
        cancel()
    }

    func cancel() {
        reading?.cancel()
        reading = nil
        picker = nil
        exporting = false
        try? FileManager.default.removeItem(at: staging)
    }

    func open() {
        let controller = UIDocumentPickerViewController(forOpeningContentTypes: [.data], asCopy: false)
        if !present(controller) { factorseal_gpui_file_picked(nil, 0) }
    }

    func save(_ name: String, bytes: UnsafePointer<UInt8>, count: Int) -> Bool {
        guard picker == nil, reading == nil, !name.isEmpty, name != ".", name != "..",
              !name.contains("/"), !name.contains("\0") else { return false }
        let url = staging.appendingPathComponent(name)
        do {
            try FileManager.default.createDirectory(at: staging, withIntermediateDirectories: false)
            let data = Data(bytesNoCopy: UnsafeMutableRawPointer(mutating: bytes), count: count, deallocator: .none)
            try data.write(to: url, options: [.completeFileProtection, .withoutOverwriting])
        } catch {
            cancel()
            return false
        }
        exporting = present(UIDocumentPickerViewController(forExporting: [url], asCopy: true))
        if !exporting { cancel() }
        return exporting
    }

    private func present(_ controller: UIDocumentPickerViewController) -> Bool {
        guard picker == nil, reading == nil else { return false }
        controller.delegate = self
        guard Host.shared.present(controller) else { return false }
        picker = controller
        return true
    }

    func documentPickerWasCancelled(_ controller: UIDocumentPickerViewController) {
        guard controller === picker else { return }
        if !exporting { factorseal_gpui_file_cancelled() }
        cancel()
    }

    func documentPicker(_ controller: UIDocumentPickerViewController, didPickDocumentsAt urls: [URL]) {
        guard controller === picker else { return }
        if exporting {
            cancel()
            if !urls.isEmpty { factorseal_gpui_file_saved() }
            return
        }
        guard let url = urls.first else {
            cancel()
            return
        }
        picker = nil
        let coordinator = NSFileCoordinator()
        reading = coordinator
        DispatchQueue.global(qos: .userInitiated).async {
            let data = Self.read(url, coordinator: coordinator)
            DispatchQueue.main.async {
                // Ignore late file provider callbacks after the vault locks.
                guard self.reading === coordinator else { return }
                self.reading = nil
                data.withUnsafeBytes { buffer in
                    factorseal_gpui_file_picked(buffer.bindMemory(to: UInt8.self).baseAddress, buffer.count)
                }
            }
        }
    }

    private static func read(_ url: URL, coordinator: NSFileCoordinator) -> Data {
        let scoped = url.startAccessingSecurityScopedResource()
        defer { if scoped { url.stopAccessingSecurityScopedResource() } }
        var result = Data()
        coordinator.coordinate(readingItemAt: url, options: [], error: nil) { file in
            let limit = 256 * 1024 * 1024
            guard let values = try? file.resourceValues(forKeys: [.fileSizeKey, .isRegularFileKey]),
                  values.isRegularFile == true, let size = values.fileSize, size <= limit,
                  let data = try? Data(contentsOf: file, options: .mappedIfSafe), data.count <= limit else { return }
            result = data
        }
        return result
    }
}
