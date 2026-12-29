import Foundation

struct SDBackendError: Error, LocalizedError, Decodable, Equatable {
    let code: String
    let message: String
    var errorDescription: String? { "\(message) (\(code))" }
}

struct SDDocumentPayload: Decodable {
    let path: String
    let size: Int
    let sha256: String
    let dataBase64: String

    func decoded() throws -> Data {
        guard let data = Data(base64Encoded: dataBase64) else {
            throw SDBackendError(code: "encoding", message: "Document base64 is invalid")
        }
        return data
    }
}

struct SDDownloadedDocument: Decodable, Equatable {
    let path: String
    let localPath: String
    let size: UInt64
    let sha256: String
}
