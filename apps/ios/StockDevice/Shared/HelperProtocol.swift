import Foundation

/// Version 1 of the file-based handback protocol.
///
/// The parent embeds an `SDHelperRequest` dictionary under `SDHelperRequest`
/// in the helper's Info.plist before signing. The helper writes
/// `Documents/Result/result.json` and data files in the same directory. The
/// parent retrieves those files through HouseArrest/AFC, never through a
/// listening port.
enum SDHelperProtocol {
    static let version = 1
    static let requestInfoPlistKey = "SDHelperRequest"
    static let resultDirectoryName = "Result"
    static let manifestName = "result.json"
    static let payloadName = "payload.bin"
    static let modeProbe = "probe"

    static func request(from info: [String: Any]) -> SDHelperRequest? {
        guard let raw = info[requestInfoPlistKey] as? [String: Any],
              let version = raw["protocolVersion"] as? Int,
              let jobID = raw["jobID"] as? String,
              let nonce = raw["nonce"] as? String,
              let mode = raw["mode"] as? String else { return nil }
        return SDHelperRequest(
            protocolVersion: version,
            jobID: jobID,
            nonce: nonce,
            mode: mode
        )
    }

    static func dictionary(for request: SDHelperRequest) -> [String: Any] {
        [
            "protocolVersion": request.protocolVersion,
            "jobID": request.jobID,
            "nonce": request.nonce,
            "mode": request.mode,
        ]
    }

    static func encoder() -> JSONEncoder {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
        encoder.dateEncodingStrategy = .iso8601
        return encoder
    }

    static func decoder() -> JSONDecoder {
        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .iso8601
        return decoder
    }
}

struct SDHelperRequest: Codable, Equatable, Sendable {
    let protocolVersion: Int
    let jobID: String
    let nonce: String
    let mode: String

    static func probe() -> SDHelperRequest {
        SDHelperRequest(
            protocolVersion: SDHelperProtocol.version,
            jobID: UUID().uuidString.lowercased(),
            nonce: UUID().uuidString.replacingOccurrences(of: "-", with: "").lowercased(),
            mode: SDHelperProtocol.modeProbe
        )
    }
}

struct SDHelperFile: Codable, Equatable, Sendable {
    let path: String
    let size: Int64
    let sha256: String
}

struct SDHelperManifest: Codable, Equatable, Sendable {
    let protocolVersion: Int
    let jobID: String
    let nonce: String
    let helperBundleID: String
    let helperVersion: String
    let helperBuild: String
    let status: String
    let startedAt: Date
    let completedAt: Date
    let files: [SDHelperFile]
    let metadata: [String: String]?
    let failure: String?

    static let successStatus = "ok"
    static let failureStatus = "failed"
}
