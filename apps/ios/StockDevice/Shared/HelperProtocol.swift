import Foundation

/// Version 1 of the file-based handback protocol.
///
/// The parent embeds an `SDHelperRequest` dictionary under `SDHelperRequest`
/// in the helper's Info.plist before signing. The helper writes
/// `Documents/Result/result.json` and data files in the same directory. The
/// parent retrieves those files through HouseArrest/AFC, never through a
/// listening port.
enum SDHelperProtocol {
    static let version = 2
    static let requestInfoPlistKey = "SDHelperRequest"
    static let resultDirectoryName = "Result"
    static let manifestName = "result.json"
    static let payloadName = "payload.bin"
    static let modeProbe = "probe"
    static let modeDecrypt = "decrypt"
    static let defaultDecryptedIPAName = "decrypted.ipa"
    static let decryptionReportName = "decryption-report.json"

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
            mode: mode,
            payloadName: raw["payloadName"] as? String,
            outputName: raw["outputName"] as? String,
            inputSHA256: raw["inputSHA256"] as? String
        )
    }

    static func dictionary(for request: SDHelperRequest) -> [String: Any] {
        var value: [String: Any] = [
            "protocolVersion": request.protocolVersion,
            "jobID": request.jobID,
            "nonce": request.nonce,
            "mode": request.mode,
        ]
        if let payloadName = request.payloadName { value["payloadName"] = payloadName }
        if let outputName = request.outputName { value["outputName"] = outputName }
        if let inputSHA256 = request.inputSHA256 { value["inputSHA256"] = inputSHA256 }
        return value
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
    let payloadName: String?
    let outputName: String?
    let inputSHA256: String?

    static func probe() -> SDHelperRequest {
        SDHelperRequest(
            protocolVersion: SDHelperProtocol.version,
            jobID: UUID().uuidString.lowercased(),
            nonce: UUID().uuidString.replacingOccurrences(of: "-", with: "").lowercased(),
            mode: SDHelperProtocol.modeProbe,
            payloadName: nil,
            outputName: nil,
            inputSHA256: nil
        )
    }

    static func decrypt(payloadName: String, inputSHA256: String) -> SDHelperRequest {
        SDHelperRequest(
            protocolVersion: SDHelperProtocol.version,
            jobID: UUID().uuidString.lowercased(),
            nonce: UUID().uuidString.replacingOccurrences(of: "-", with: "").lowercased(),
            mode: SDHelperProtocol.modeDecrypt,
            payloadName: payloadName,
            outputName: SDHelperProtocol.defaultDecryptedIPAName,
            inputSHA256: inputSHA256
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
