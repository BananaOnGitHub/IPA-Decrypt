import Foundation
import Combine

struct SDSigningSummary: Equatable {
    let profileName: String
    let profileUUID: String
    let teamIdentifier: String
    let applicationIdentifier: String
    let expirationDate: Date
    let bundleIdentifier: String
    let hasP12: Bool

    var isExpired: Bool { expirationDate <= Date() }
}

enum SDConnectionState: Equatable {
    case disconnected
    case tunnelUnavailable
    case connecting
    case connected

    var title: String {
        switch self {
        case .disconnected: return "Not connected"
        case .tunnelUnavailable: return "External tunnel unavailable"
        case .connecting: return "Connecting…"
        case .connected: return "Connected"
        }
    }
}

struct SDHelperRunReport: Codable, Equatable, Identifiable {
    let id: String
    let helperBundleID: String
    let helperSize: Int64
    let helperSHA256: String
    let launchedPID: UInt32
    let launchMethod: String
    let processObserved: Bool
    let manifest: SDHelperManifest
    let files: [SDReceivedFile]
    let helperRemoved: Bool
    let completedAt: Date

    struct SDReceivedFile: Codable, Equatable {
        let name: String
        let url: URL
        let size: Int64
        let sha256: String
    }
}

enum SDCoordinatorError: LocalizedError {
    case noPairing
    case missingRemotePairingKeys
    case noTunnel
    case noSigning
    case helperExecutableMissing
    case helperCleanupFailed(String)

    var errorDescription: String? {
        switch self {
        case .noPairing: return "Import an iLoader/RPPairing pairing record first."
        case .missingRemotePairingKeys:
            return "This pairing record is lockdown-only. Re-export it with iLoader so it contains RPPairing keys."
        case .noTunnel:
            return "Start the external local tunnel, then check tunnel status again."
        case .noSigning:
            return "Import a development p12, provisioning profile and password first."
        case .helperExecutableMissing:
            return "The helper template has no executable name."
        case .helperCleanupFailed(let reason):
            return "The helper result was retrieved, but helper cleanup failed: \(reason)."
        }
    }
}

@MainActor
final class SDStockDeviceCoordinator: ObservableObject {
    @Published private(set) var pairing: SDPairingSummary?
    @Published private(set) var signing: SDSigningSummary?
    @Published private(set) var tunnelEndpoint: SDTunnelEndpoint?
    @Published private(set) var diagnostics: SDRSDDiagnostics?
    @Published private(set) var connectionState: SDConnectionState = .disconnected
    @Published private(set) var activity: String?
    @Published private(set) var lastReport: SDHelperRunReport?
    @Published private(set) var lastError: String?
    @Published private(set) var backendVersion: String?

    private let pairingStore: SDPairingRecordStore
    private let signingStore: SDSigningStore
    private var signingMaterial: SDHelperSigningMaterial?
    private var session: SDRSDSession?
    private let defaults: UserDefaults
    private let fileManager: FileManager
    private let resultsRoot: URL

    init(
        pairingStore: SDPairingRecordStore = SDPairingRecordStore(),
        signingStore: SDSigningStore = SDSigningStore(),
        defaults: UserDefaults = .standard,
        fileManager: FileManager = .default
    ) {
        self.pairingStore = pairingStore
        self.signingStore = signingStore
        self.defaults = defaults
        self.fileManager = fileManager
        self.resultsRoot = fileManager.urls(for: .applicationSupportDirectory, in: .userDomainMask)[0]
            .appendingPathComponent("IPALab", isDirectory: true)
            .appendingPathComponent("StockDevice", isDirectory: true)
            .appendingPathComponent("Results", isDirectory: true)
        refreshStores()
        backendVersion = try? {
            let version = try SDFFI.version()
            return "StockDevice \(version.ffiVersion) · idevice \(version.ideviceVersion)"
        }()
    }

    var isBusy: Bool { activity != nil }

    var manualPort: UInt16? {
        get { UInt16(defaults.string(forKey: SDTunnelDefaults.manualPortPreferenceKey) ?? "") }
        set {
            if let newValue {
                defaults.set(String(newValue), forKey: SDTunnelDefaults.manualPortPreferenceKey)
            } else {
                defaults.removeObject(forKey: SDTunnelDefaults.manualPortPreferenceKey)
            }
            tunnelEndpoint = nil
            if connectionState != .disconnected {
                closeSession()
                diagnostics = nil
                connectionState = .disconnected
            }
        }
    }

    func refreshStores() {
        pairing = pairingStore.current?.summary
        do {
            let material = try signingStore.load()
            signingMaterial = material
            signing = material.map {
                SDSigningSummary(
                    profileName: $0.profile.name,
                    profileUUID: $0.profile.uuid,
                    teamIdentifier: $0.profile.teamIdentifier,
                    applicationIdentifier: $0.profile.applicationIdentifier,
                    expirationDate: $0.profile.expirationDate,
                    bundleIdentifier: $0.bundleIdentifier,
                    hasP12: true
                )
            }
        } catch {
            signingMaterial = nil
            signing = nil
            lastError = error.localizedDescription
        }
    }

    // MARK: Pairing

    func importPairing(_ data: Data) throws {
        let parsed = try SDPairingParser.parse(data)
        _ = try SDFFI.validatePairing(data)
        _ = try pairingStore.importData(parsed.data)
        pairing = parsed.summary
        disconnect(preserveState: false)
        lastError = nil
        activity = nil
    }

    func removePairing() throws {
        try pairingStore.remove()
        pairing = nil
        disconnect(preserveState: false)
    }

    // MARK: Signing

    func saveSigning(
        p12Data: Data,
        password: String,
        profileData: Data,
        bundleIDPreference: String?
    ) throws {
        let material = try signingStore.save(
            p12Data: p12Data,
            password: password,
            profileData: profileData,
            bundleIDPreference: bundleIDPreference
        )
        signingMaterial = material
        signing = SDSigningSummary(
            profileName: material.profile.name,
            profileUUID: material.profile.uuid,
            teamIdentifier: material.profile.teamIdentifier,
            applicationIdentifier: material.profile.applicationIdentifier,
            expirationDate: material.profile.expirationDate,
            bundleIdentifier: material.bundleIdentifier,
            hasP12: true
        )
        lastError = nil
    }

    func removeSigning() throws {
        try signingStore.remove()
        signingMaterial = nil
        signing = nil
    }

    // MARK: Tunnel / RSD lifecycle

    func checkTunnel() async {
        activity = "Checking the external tunnel"
        let manual = manualPort
        let endpoint = try? await runDetached { SDTunnelDiscovery.resolve(manualPort: manual) }
        tunnelEndpoint = endpoint
        if endpoint == nil {
            disconnect(preserveState: true)
            connectionState = .tunnelUnavailable
            lastError = SDCoordinatorError.noTunnel.localizedDescription
        } else {
            lastError = nil
        }
        activity = nil
    }

    func connect() async {
        do {
            try await connectInternal(reconnecting: false)
        } catch {
            lastError = error.localizedDescription
            connectionState = tunnelEndpoint == nil ? .tunnelUnavailable : .disconnected
            activity = nil
        }
    }

    private func connectInternal(reconnecting: Bool) async throws {
        guard let record = pairingStore.current else { throw SDCoordinatorError.noPairing }
        guard record.canOpenRemotePairingSession else { throw SDCoordinatorError.missingRemotePairingKeys }
        if reconnecting {
            closeSession()
        } else {
            closeSession()
            connectionState = .connecting
            activity = "Discovering the local RemotePairing endpoint"
            if tunnelEndpoint == nil {
                let manual = manualPort
                tunnelEndpoint = try await runDetached { SDTunnelDiscovery.resolve(manualPort: manual) }
            }
        }
        guard let endpoint = tunnelEndpoint else {
            connectionState = .tunnelUnavailable
            throw SDCoordinatorError.noTunnel
        }
        activity = reconnecting ? "Reconnecting to the device" : "Authenticating the paired device"
        let pairingData = record.data
        let opened = try await runDetached {
            try SDRSDSession.open(
                pairingData: pairingData,
                hostname: "IPA-Decrypt",
                ipv4: endpoint.ipv4,
                port: endpoint.port
            )
        }
        session = opened
        activity = "Discovering RSD services"
        let info = try await runDetached { try opened.diagnostics() }
        diagnostics = info
        connectionState = .connected
        activity = nil
        lastError = nil
    }

    func disconnect() {
        disconnect(preserveState: false)
        diagnostics = nil
        connectionState = .disconnected
        tunnelEndpoint = nil
    }

    private func disconnect(preserveState: Bool) {
        closeSession()
        diagnostics = nil
        if !preserveState {
            connectionState = .disconnected
        }
    }

    private func closeSession() {
        let current = session
        session = nil
        current?.close()
    }

    // MARK: Helper probe

    func runHelperProbe() async {
        guard !isBusy else { return }
        activity = "Preparing the helper probe"
        lastError = nil
        lastReport = nil
        let runRoot = fileManager.temporaryDirectory
            .appendingPathComponent("StockDevice-run-\(UUID().uuidString)", isDirectory: true)
        let helperURL = runRoot.appendingPathComponent("StockDeviceHelper.ipa")
        var installed = false
        var helperRemoved = false
        var helperBundleID = ""
        var prepared: SDPreparedHelper?

        do {
            guard let material = try signingStore.load() else { throw SDCoordinatorError.noSigning }
            signingMaterial = material
            pairingStore.reload()
            guard let record = pairingStore.current else { throw SDCoordinatorError.noPairing }
            guard record.canOpenRemotePairingSession else {
                throw SDCoordinatorError.missingRemotePairingKeys
            }
            if connectionState != .connected || session == nil {
                try await connectInternal(reconnecting: false)
            }
            guard tunnelEndpoint != nil, session != nil else {
                throw SDCoordinatorError.noTunnel
            }

            let request = SDHelperRequest.probe()
            let template = try SDHelperPackageBuilder.bundledTemplate()
            #if canImport(ZSign)
            let builder = SDHelperPackageBuilder(templateURL: template, signer: SDZSignHelperSigner())
            #else
            let builder = SDHelperPackageBuilder(templateURL: template, signer: MissingStockDeviceSigner())
            #endif
            activity = "Embedding the request and signing the helper"
            prepared = try await runDetached {
                try builder.prepare(signing: material, request: request, outputURL: helperURL)
            }
            guard let prepared else { throw SDCoordinatorError.helperExecutableMissing }
            helperBundleID = prepared.bundleIdentifier

            activity = "Installing the development-signed helper"
            if let existing = session {
                _ = try? await runDetached { try existing.uninstall(bundleID: prepared.bundleIdentifier) }
            }
            // Mark as potentially present before the request so a partial
            // install is also cleaned up if the service reports failure.
            installed = true
            try await withReconnect({ session in
                try session.install(ipaPath: prepared.ipaURL.path, bundleID: prepared.bundleIdentifier)
            })

            activity = "Launching and monitoring the helper"
            let launch = try await withReconnect { session in
                try session.launch(bundleID: prepared.bundleIdentifier)
            }
            let pid = launch.pid
            var processObserved = false
            if let processes = try? await withReconnect({ session in
                try session.processes(bundleID: "")
            }) {
                // executable paths live in bundle containers and generally do
                // not include the bundle identifier; match the launched PID.
                processObserved = processes.contains(where: { $0.pid == pid })
            }

            activity = "Retrieving and verifying the helper result"
            let destination = resultsRoot.appendingPathComponent(request.jobID, isDirectory: true)
            let primaryReader = SDHelperResultReader(timeout: 30, pollInterval: 0.75)
            let recoveryReader = SDHelperResultReader(timeout: 30, pollInterval: 0.75)
            let result: SDRetrievedHelperResult
            do {
                guard let current = session else { throw SDBackendError(code: "session_invalid", message: "No session") }
                result = try await runDetached {
                    try primaryReader.retrieve(
                        session: current,
                        helperBundleID: prepared.bundleIdentifier,
                        request: request,
                        destinationDirectory: destination
                    )
                }
            } catch {
                // The helper keeps running (or leaves Documents) if the local
                // session drops or the device sleeps. Reopen once and resume
                // retrieval without reinstalling the helper.
                guard Self.isRecoverableResultFailure(error) else { throw error }
                try await connectInternal(reconnecting: true)
                guard let reopened = session else { throw SDBackendError(code: "session_invalid", message: "No session") }
                result = try await runDetached {
                    try recoveryReader.retrieve(
                        session: reopened,
                        helperBundleID: prepared.bundleIdentifier,
                        request: request,
                        destinationDirectory: destination
                    )
                }
            }

            activity = "Removing the helper"
            do {
                try await withReconnect { session in
                    try session.uninstall(bundleID: prepared.bundleIdentifier)
                }
                helperRemoved = true
            } catch {
                lastError = SDCoordinatorError.helperCleanupFailed(error.localizedDescription).localizedDescription
            }
            installed = false

            let report = SDHelperRunReport(
                id: request.jobID,
                helperBundleID: prepared.bundleIdentifier,
                helperSize: prepared.size,
                helperSHA256: prepared.sha256,
                launchedPID: pid,
                launchMethod: launch.method,
                processObserved: processObserved,
                manifest: result.manifest,
                files: result.files.map {
                    SDHelperRunReport.SDReceivedFile(
                        name: $0.name,
                        url: $0.url,
                        size: $0.size,
                        sha256: $0.sha256
                    )
                },
                helperRemoved: helperRemoved,
                completedAt: Date()
            )
            lastReport = report
            activity = nil
        } catch {
            lastError = error.localizedDescription
            if installed, !helperBundleID.isEmpty {
                // Best-effort cleanup on every failure path. Keep the
                // retrieval error as the primary diagnosis.
                activity = "Cleaning up the helper after failure"
                let cleanup = await recoverCleanup(bundleID: helperBundleID)
                if !cleanup {
                    lastError = "\(error.localizedDescription) Cleanup of \(helperBundleID) also failed."
                }
            }
            activity = nil
        }
        try? fileManager.removeItem(at: runRoot)
    }

    private static func isRecoverableResultFailure(_ error: Error) -> Bool {
        if let backend = error as? SDBackendError, backend.code == "session_invalid" { return true }
        guard let result = error as? SDHelperResultError else { return false }
        switch result {
        case .timedOut, .transferFailed: return true
        default: return false
        }
    }

    private func recoverCleanup(bundleID: String) async -> Bool {
        if connectionState == .connected, let current = session,
           (try? await runDetached({ try current.uninstall(bundleID: bundleID) })) != nil {
            return true
        }
        guard (try? await connectInternal(reconnecting: true)) != nil, let reopened = session else {
            return false
        }
        return (try? await runDetached({ try reopened.uninstall(bundleID: bundleID) })) != nil
    }

    /// Retries one service operation after reopening a dropped session. The
    /// same tunnel endpoint is reused; a missing tunnel fails cleanly.
    private func withReconnect<T>(
        _ operation: @escaping @Sendable (SDRSDSession) throws -> T
    ) async throws -> T {
        guard let current = session else {
            throw SDBackendError(code: "session_invalid", message: "No RSD session")
        }
        do {
            return try await runDetached { try operation(current) }
        } catch let backend as SDBackendError where backend.code == "session_invalid" || backend.code.hasSuffix("_failed") {
            try await connectInternal(reconnecting: true)
            guard let reopened = session else { throw backend }
            return try await runDetached { try operation(reopened) }
        }
    }

    private func runDetached<T: Sendable>(_ work: @escaping @Sendable () throws -> T) async throws -> T {
        try await Task.detached(priority: .userInitiated) { try work() }.value
    }
}

#if !canImport(ZSign)
/// Only used when ZSignApple is absent from an IDE index/Linux test build.
struct MissingStockDeviceSigner: SDHelperSigner {
    func sign(folder: URL, material: SDHelperSigningMaterial) throws {
        throw SDHelperPackageError.signingFailed(-99)
    }
}
#endif
