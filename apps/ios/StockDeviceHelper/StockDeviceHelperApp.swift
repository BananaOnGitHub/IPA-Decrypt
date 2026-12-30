import SwiftUI
import CryptoKit

@main
struct StockDeviceHelperApp: App {
    @StateObject private var state = HelperRunState()

    var body: some Scene {
        WindowGroup {
            HelperView(state: state)
                .task { await state.runIfNeeded() }
        }
    }
}

@MainActor
final class HelperRunState: ObservableObject {
    @Published var title = "Stock Device Helper"
    @Published var detail = "Waiting for the request embedded by IPA-Decrypt."
    @Published var finished = false
    @Published var success = false
    private var started = false

    func runIfNeeded() async {
        guard !started else { return }
        started = true
        let info = Bundle.main.infoDictionary ?? [:]
        let request = SDHelperProtocol.request(from: info)
        do {
            guard let request else {
                throw HelperWriteError.missingRequest
            }
            guard request.protocolVersion == SDHelperProtocol.version else {
                throw HelperWriteError.unsupportedProtocol(request.protocolVersion)
            }
            guard request.mode == SDHelperProtocol.modeProbe || request.mode == SDHelperProtocol.modeDecrypt else {
                throw HelperWriteError.unsupportedMode(request.mode)
            }
            title = request.mode == SDHelperProtocol.modeDecrypt ? "Decrypting embedded app…" : "Running helper probe…"
            detail = "Keep this screen open until it says Delivered."
            let manifest = try await Task.detached(priority: .userInitiated) {
                if request.mode == SDHelperProtocol.modeDecrypt {
                    return try HelperDecryptEngine.writeDecrypt(request: request)
                }
                return try HelperWriter.writeProbe(request: request)
            }.value
            success = manifest.status == SDHelperManifest.successStatus
            finished = true
            title = success ? "Delivered" : "Helper failed"
            detail = success
                ? "The result is ready for IPA-Decrypt. You can switch back."
                : (manifest.failure ?? "The result could not be written.")
        } catch {
            finished = true
            success = false
            title = "Helper failed"
            detail = "Open IPA-Decrypt and launch a new helper run. \(error.localizedDescription)"
            if let request {
                try? HelperWriter.writeFailure(request: request, reason: error.localizedDescription)
            }
        }
    }
}

enum HelperWriteError: LocalizedError {
    case missingRequest
    case unsupportedProtocol(Int)
    case unsupportedMode(String)
    case resultDirectory

    var errorDescription: String? {
        switch self {
        case .missingRequest: return "No embedded request."
        case .unsupportedProtocol(let version): return "Unsupported protocol \(version)."
        case .unsupportedMode(let mode): return "Unsupported mode \(mode)."
        case .resultDirectory: return "Documents/Result is unavailable."
        }
    }
}

enum HelperWriter {
    static func writeProbe(request: SDHelperRequest) throws -> SDHelperManifest {
        let started = Date()
        let info = Bundle.main.infoDictionary ?? [:]
        let bundleID = info["CFBundleIdentifier"] as? String ?? "unknown"
        let version = info["CFBundleShortVersionString"] as? String ?? "0"
        let build = info["CFBundleVersion"] as? String ?? "0"
        let fileManager = FileManager.default
        guard let documents = fileManager.urls(for: .documentDirectory, in: .userDomainMask).first else {
            throw HelperWriteError.resultDirectory
        }
        let resultDirectory = documents.appendingPathComponent(SDHelperProtocol.resultDirectoryName, isDirectory: true)
        try? fileManager.removeItem(at: resultDirectory)
        try fileManager.createDirectory(at: resultDirectory, withIntermediateDirectories: true)

        // A deterministic, non-trivial artifact exercises more than an empty
        // file transfer and makes corruption observable without exporting data
        // from the target app or any secret.
        let header = Data("IPA-Decrypt helper protocol \(request.protocolVersion)\n\(request.jobID)\n\(request.nonce)\n".utf8)
        var payload = header
        var mixer = UInt32(0x811c9dc5)
        for byte in header {
            mixer = (mixer ^ UInt32(byte)) &* 16777619
        }
        var counter = UInt32(0)
        while payload.count < 65_536 {
            mixer = (mixer &+ counter) &* 1664525 &+ 1013904223
            payload.append(UInt8(truncatingIfNeeded: mixer >> 16))
            counter &+= 1
        }
        let payloadURL = resultDirectory.appendingPathComponent(SDHelperProtocol.payloadName)
        try payload.write(to: payloadURL, options: [.atomic, .completeFileProtection])
        let digest = SHA256.hash(data: payload).map { String(format: "%02x", $0) }.joined()

        let completed = Date()
        let manifest = SDHelperManifest(
            protocolVersion: SDHelperProtocol.version,
            jobID: request.jobID,
            nonce: request.nonce,
            helperBundleID: bundleID,
            helperVersion: version,
            helperBuild: build,
            status: SDHelperManifest.successStatus,
            startedAt: started,
            completedAt: completed,
            files: [SDHelperFile(path: SDHelperProtocol.payloadName, size: Int64(payload.count), sha256: digest)],
            metadata: [
                "mode": request.mode,
                "osVersion": ProcessInfo.processInfo.operatingSystemVersionString,
            ],
            failure: nil
        )
        let data = try SDHelperProtocol.encoder().encode(manifest)
        try data.write(
            to: resultDirectory.appendingPathComponent(SDHelperProtocol.manifestName),
            options: [.atomic, .completeFileProtection]
        )
        return manifest
    }

    /// Best effort: called only if writing the normal result threw. It keeps
    /// the failure structured and attributable to the request even when no
    /// payload could be produced.
    static func writeFailure(request: SDHelperRequest, reason: String) throws {
        let info = Bundle.main.infoDictionary ?? [:]
        let bundleID = info["CFBundleIdentifier"] as? String ?? "unknown"
        let version = info["CFBundleShortVersionString"] as? String ?? "0"
        let build = info["CFBundleVersion"] as? String ?? "0"
        let fileManager = FileManager.default
        guard let documents = fileManager.urls(for: .documentDirectory, in: .userDomainMask).first else {
            throw HelperWriteError.resultDirectory
        }
        let resultDirectory = documents.appendingPathComponent(SDHelperProtocol.resultDirectoryName, isDirectory: true)
        try fileManager.createDirectory(at: resultDirectory, withIntermediateDirectories: true)
        let now = Date()
        let manifest = SDHelperManifest(
            protocolVersion: SDHelperProtocol.version,
            jobID: request.jobID,
            nonce: request.nonce,
            helperBundleID: bundleID,
            helperVersion: version,
            helperBuild: build,
            status: SDHelperManifest.failureStatus,
            startedAt: now,
            completedAt: now,
            files: [],
            metadata: ["mode": request.mode],
            failure: String(reason.prefix(500))
        )
        let data = try SDHelperProtocol.encoder().encode(manifest)
        try data.write(
            to: resultDirectory.appendingPathComponent(SDHelperProtocol.manifestName),
            options: [.atomic, .completeFileProtection]
        )
    }
}

private struct HelperView: View {
    @ObservedObject var state: HelperRunState

    var body: some View {
        VStack(spacing: 18) {
            Image(systemName: state.finished ? (state.success ? "checkmark.seal.fill" : "exclamationmark.triangle.fill") : "wrench.and.screwdriver.fill")
                .font(.system(size: 54))
                .foregroundStyle(state.finished && !state.success ? .orange : .blue)
            Text(state.title)
                .font(.title2.bold())
                .multilineTextAlignment(.center)
            Text(state.detail)
                .foregroundStyle(.secondary)
                .multilineTextAlignment(.center)
        }
        .padding(32)
    }
}
