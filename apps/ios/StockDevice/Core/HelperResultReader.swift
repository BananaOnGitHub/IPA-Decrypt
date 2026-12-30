import Foundation

protocol SDHelperResultSession {
    func readDocument(bundleID: String, path: String, maxBytes: Int) throws -> SDDocumentPayload
    func downloadDocument(bundleID: String, path: String, to localURL: URL, maxBytes: UInt64) throws -> SDDownloadedDocument
}


enum SDHelperResultError: LocalizedError, Equatable {
    case manifestTooLarge
    case manifestMalformed
    case helperReportedFailure(String)
    case protocolVersion(Int)
    case jobMismatch
    case bundleMismatch
    case invalidFileList
    case invalidFileName(String)
    case integrityMismatch(String)
    case timedOut(String)
    case transferFailed(String)

    var errorDescription: String? {
        switch self {
        case .manifestTooLarge: return "The helper result manifest is too large."
        case .manifestMalformed: return "The helper result manifest is malformed."
        case .helperReportedFailure(let reason): return "The helper reported failure: \(reason)."
        case .protocolVersion(let version): return "Unsupported helper protocol version \(version)."
        case .jobMismatch: return "The helper result belongs to another job."
        case .bundleMismatch: return "The helper result belongs to another helper bundle."
        case .invalidFileList: return "The helper manifest has no files or duplicates."
        case .invalidFileName(let name): return "The helper manifest contains an unsafe file name: \(name)."
        case .integrityMismatch(let name): return "The retrieved helper file failed size or SHA-256 verification: \(name)."
        case .timedOut(let stage): return "Timed out waiting for the helper: \(stage)."
        case .transferFailed(let reason): return "Could not retrieve the helper result: \(reason)."
        }
    }
}

struct SDRetrievedFile: Equatable {
    let name: String
    let url: URL
    let size: Int64
    let sha256: String
}

struct SDRetrievedHelperResult: Equatable {
    let manifest: SDHelperManifest
    let directoryURL: URL
    let files: [SDRetrievedFile]

    func file(named name: String) -> URL? {
        files.first(where: { $0.name == name })?.url
    }
}

/// Validates the versioned result manifest independently of transport.
enum SDHelperManifestValidator {
    static func validate(
        _ manifest: SDHelperManifest,
        request: SDHelperRequest,
        helperBundleID: String
    ) throws {
        guard manifest.protocolVersion == request.protocolVersion else {
            throw SDHelperResultError.protocolVersion(manifest.protocolVersion)
        }
        guard manifest.jobID == request.jobID, manifest.nonce == request.nonce else {
            throw SDHelperResultError.jobMismatch
        }
        guard manifest.helperBundleID == helperBundleID else {
            throw SDHelperResultError.bundleMismatch
        }
        guard manifest.status == SDHelperManifest.successStatus else {
            let reason = manifest.failure?.isEmpty == false ? manifest.failure! : manifest.status
            throw SDHelperResultError.helperReportedFailure(reason)
        }
        guard !manifest.files.isEmpty else { throw SDHelperResultError.invalidFileList }
        var seen = Set<String>()
        for file in manifest.files {
            guard isValidName(file.path) else { throw SDHelperResultError.invalidFileName(file.path) }
            guard seen.insert(file.path).inserted else { throw SDHelperResultError.invalidFileList }
            guard file.size >= 0, file.sha256.count == 64,
                  file.sha256.allSatisfy({ $0.isHexDigit }) else {
                throw SDHelperResultError.integrityMismatch(file.path)
            }
        }
        if request.mode == SDHelperProtocol.modeProbe,
           !seen.contains(SDHelperProtocol.payloadName) {
            throw SDHelperResultError.invalidFileList
        }
        if request.mode == SDHelperProtocol.modeDecrypt {
            guard let outputName = request.outputName, seen.contains(outputName) else {
                throw SDHelperResultError.invalidFileList
            }
        }
    }

    static func isValidName(_ name: String) -> Bool {
        guard !name.isEmpty, name.count <= 128,
              name != ".", name != "..",
              !name.contains("/"), !name.contains("\\"),
              !name.contains("\0") else { return false }
        return name.unicodeScalars.allSatisfy {
            CharacterSet.alphanumerics.contains($0) || "._-".unicodeScalars.contains($0)
        }
    }
}

/// Retrieves `Result/result.json`, then every file it declares, using only
/// HouseArrest/AFC through the active RSD session. All files are staged in a
/// temporary directory and published atomically after digest verification.
struct SDHelperResultReader {
    let timeout: TimeInterval
    let pollInterval: TimeInterval
    let maximumManifestBytes: Int
    let maximumFileBytes: UInt64
    let now: () -> Date
    let sleep: (TimeInterval) -> Void

    init(
        timeout: TimeInterval = 60,
        pollInterval: TimeInterval = 0.5,
        maximumManifestBytes: Int = 262_144,
        maximumFileBytes: UInt64 = 128 * 1024 * 1024,
        now: @escaping () -> Date = Date.init,
        sleep: @escaping (TimeInterval) -> Void = { Thread.sleep(forTimeInterval: $0) }
    ) {
        self.timeout = timeout
        self.pollInterval = pollInterval
        self.maximumManifestBytes = maximumManifestBytes
        self.maximumFileBytes = maximumFileBytes
        self.now = now
        self.sleep = sleep
    }

    func retrieve(
        session: SDHelperResultSession,
        helperBundleID: String,
        request: SDHelperRequest,
        destinationDirectory: URL,
        fileManager: FileManager = .default
    ) throws -> SDRetrievedHelperResult {
        let manifestPath = "\(SDHelperProtocol.resultDirectoryName)/\(SDHelperProtocol.manifestName)"
        let deadline = now().addingTimeInterval(timeout)
        var lastManifestError: Error?

        var manifestData: Data?
        while manifestData == nil {
            do {
                let payload = try session.readDocument(
                    bundleID: helperBundleID,
                    path: manifestPath,
                    maxBytes: maximumManifestBytes
                )
                guard payload.size <= maximumManifestBytes,
                      payload.dataBase64.utf8.count <= maximumManifestBytes * 2,
                      let decoded = Data(base64Encoded: payload.dataBase64),
                      decoded.count <= maximumManifestBytes else {
                    throw SDHelperResultError.manifestTooLarge
                }
                guard SDHashing.sha256Hex(decoded) == payload.sha256 else {
                    throw SDHelperResultError.integrityMismatch(SDHelperProtocol.manifestName)
                }
                manifestData = decoded
                lastManifestError = nil
            } catch {
                if let backend = error as? SDBackendError, backend.code == "session_invalid" {
                    throw error
                }
                lastManifestError = error
                if now() >= deadline { break }
                sleep(pollInterval)
            }
        }
        guard let manifestData else {
            if let backend = lastManifestError as? SDBackendError {
                throw SDHelperResultError.transferFailed(backend.message)
            }
            throw SDHelperResultError.timedOut("result.json after \(String(format: "%.0f", timeout)) seconds")
        }
        let manifest: SDHelperManifest
        do {
            manifest = try SDHelperProtocol.decoder().decode(SDHelperManifest.self, from: manifestData)
        } catch {
            throw SDHelperResultError.manifestMalformed
        }
        try SDHelperManifestValidator.validate(manifest, request: request, helperBundleID: helperBundleID)

        let parent = destinationDirectory.deletingLastPathComponent()
        try fileManager.createDirectory(at: parent, withIntermediateDirectories: true)
        let staging = parent.appendingPathComponent(".result-\(UUID().uuidString)", isDirectory: true)
        try fileManager.createDirectory(at: staging, withIntermediateDirectories: true)
        do {
            var retrieved: [SDRetrievedFile] = []
            for file in manifest.files {
                let localURL = staging.appendingPathComponent(file.path)
                var lastError: Error?
                var finished = false
                for _ in 0..<2 where !finished {
                    try? fileManager.removeItem(at: localURL)
                    do {
                        let result = try session.downloadDocument(
                            bundleID: helperBundleID,
                            path: "\(SDHelperProtocol.resultDirectoryName)/\(file.path)",
                            to: localURL,
                            maxBytes: min(maximumFileBytes, UInt64(file.size))
                        )
                        let values = try localURL.resourceValues(forKeys: [.fileSizeKey])
                        let actualSize = Int64(values.fileSize ?? 0)
                        let actualHash = try SDHashing.sha256Hex(fileAt: localURL)
                        guard result.size == UInt64(file.size),
                              result.sha256 == file.sha256,
                              actualSize == file.size,
                              actualHash == file.sha256 else {
                            throw SDHelperResultError.integrityMismatch(file.path)
                        }
                        retrieved.append(SDRetrievedFile(
                            name: file.path,
                            url: localURL,
                            size: actualSize,
                            sha256: actualHash
                        ))
                        finished = true
                    } catch {
                        if let backend = error as? SDBackendError, backend.code == "session_invalid" {
                            throw error
                        }
                        lastError = error
                    }
                }
                guard finished else {
                    if let mismatch = lastError as? SDHelperResultError,
                       case .integrityMismatch = mismatch { throw mismatch }
                    if let backend = lastError as? SDBackendError {
                        throw SDHelperResultError.transferFailed(backend.message)
                    }
                    throw lastError ?? SDHelperResultError.transferFailed("unknown error")
                }
            }
            if fileManager.fileExists(atPath: destinationDirectory.path) {
                try fileManager.removeItem(at: destinationDirectory)
            }
            try fileManager.moveItem(at: staging, to: destinationDirectory)
            let published = retrieved.map {
                SDRetrievedFile(
                    name: $0.name,
                    url: destinationDirectory.appendingPathComponent($0.name),
                    size: $0.size,
                    sha256: $0.sha256
                )
            }
            return SDRetrievedHelperResult(
                manifest: manifest,
                directoryURL: destinationDirectory,
                files: published
            )
        } catch {
            try? fileManager.removeItem(at: staging)
            throw error
        }
    }
}
