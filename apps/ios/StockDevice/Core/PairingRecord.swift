import Foundation

/// Read-only classification of an imported pairing record. Secrets stay in
/// `SDPairingRecord.data` and are never included in descriptions or diagnostics.
enum SDPairingKind: String, Codable, Equatable {
    case remotePairing
    case lockdown
    case merged
}

struct SDPairingSummary: Codable, Equatable, CustomStringConvertible {
    let kind: SDPairingKind
    let identifier: String?
    let deviceUDID: String?
    let hasRemotePairingKeys: Bool
    let hasLockdownKeys: Bool
    let hasAlternateIRK: Bool

    /// Redacted representation suitable for logs; identifiers are exposed only
    /// through their explicit properties for the user interface.
    var description: String {
        "SDPairingSummary(kind: \(kind.rawValue), remoteKeys: \(hasRemotePairingKeys), lockdownKeys: \(hasLockdownKeys))"
    }
}

struct SDPairingRecord: Equatable {
    let data: Data
    let summary: SDPairingSummary

    var kind: SDPairingKind { summary.kind }
    var canOpenRemotePairingSession: Bool {
        kind == .remotePairing || kind == .merged
    }
}

enum SDPairingParseError: LocalizedError, Equatable {
    case empty
    case tooLarge
    case notPlist
    case unsupportedFormat
    case invalidRemoteField(String)
    case invalidLockdownField(String)

    var errorDescription: String? {
        switch self {
        case .empty: return "The pairing record is empty."
        case .tooLarge: return "The pairing record exceeds 1 MiB."
        case .notPlist: return "The pairing record is not a property list."
        case .unsupportedFormat: return "The pairing record contains neither RPPairing nor lockdown fields."
        case .invalidRemoteField(let field): return "Invalid RPPairing field: \(field)."
        case .invalidLockdownField(let field): return "Invalid lockdown field: \(field)."
        }
    }
}

/// Parses the RPPairing dictionary written by idevice tools and the merged
/// lockdown + RPPairing plist written by current iLoader releases.
enum SDPairingParser {
    static let maximumBytes = 1_048_576

    private static let lockdownStringFields = ["HostID", "SystemBUID"]
    private static let lockdownDataFields = [
        "DeviceCertificate", "HostCertificate", "HostPrivateKey",
        "RootCertificate", "RootPrivateKey",
    ]

    static func parse(_ data: Data) throws -> SDPairingRecord {
        guard !data.isEmpty else { throw SDPairingParseError.empty }
        guard data.count <= maximumBytes else { throw SDPairingParseError.tooLarge }

        let object: Any
        do {
            object = try PropertyListSerialization.propertyList(from: data, options: [], format: nil)
        } catch {
            throw SDPairingParseError.notPlist
        }
        guard let dictionary = object as? [String: Any] else {
            throw SDPairingParseError.notPlist
        }

        let hasRemoteKeys = ["public_key", "private_key", "identifier"].contains { dictionary[$0] != nil }
        let hasAltIRK = dictionary["alt_irk"] != nil
        let hasLockdownKeys = lockdownDataFields.contains { dictionary[$0] != nil }
            || lockdownStringFields.contains { dictionary[$0] != nil }

        let remoteValid: Bool
        if hasRemoteKeys {
            guard let publicKey = dictionary["public_key"] as? Data, publicKey.count == 32 else {
                throw SDPairingParseError.invalidRemoteField("public_key")
            }
            guard let privateKey = dictionary["private_key"] as? Data, privateKey.count == 32 else {
                throw SDPairingParseError.invalidRemoteField("private_key")
            }
            guard let identifier = dictionary["identifier"] as? String,
                  !identifier.isEmpty, identifier.count <= 128 else {
                throw SDPairingParseError.invalidRemoteField("identifier")
            }
            if let irk = dictionary["alt_irk"] {
                guard let irkData = irk as? Data, irkData.count == 16 else {
                    throw SDPairingParseError.invalidRemoteField("alt_irk")
                }
            }
            remoteValid = true
        } else {
            remoteValid = false
        }

        let lockdownValid: Bool
        if hasLockdownKeys {
            for field in lockdownStringFields {
                guard let value = dictionary[field] as? String, !value.isEmpty else {
                    throw SDPairingParseError.invalidLockdownField(field)
                }
            }
            for field in lockdownDataFields {
                guard let value = dictionary[field] as? Data, !value.isEmpty else {
                    throw SDPairingParseError.invalidLockdownField(field)
                }
            }
            if let escrow = dictionary["EscrowBag"] {
                guard let value = escrow as? Data, !value.isEmpty else {
                    throw SDPairingParseError.invalidLockdownField("EscrowBag")
                }
            }
            lockdownValid = true
        } else {
            lockdownValid = false
        }

        let kind: SDPairingKind
        switch (remoteValid, lockdownValid) {
        case (true, true): kind = .merged
        case (true, false): kind = .remotePairing
        case (false, true): kind = .lockdown
        case (false, false): throw SDPairingParseError.unsupportedFormat
        }

        let identifier = remoteValid ? dictionary["identifier"] as? String : nil
        var deviceUDID: String?
        if let value = dictionary["UDID"] as? String, !value.isEmpty {
            deviceUDID = value
        } else if let value = dictionary["UniqueDeviceID"] as? String, !value.isEmpty {
            deviceUDID = value
        }

        let summary = SDPairingSummary(
            kind: kind,
            identifier: identifier,
            deviceUDID: deviceUDID,
            hasRemotePairingKeys: remoteValid,
            hasLockdownKeys: lockdownValid,
            hasAlternateIRK: hasAltIRK
        )
        return SDPairingRecord(data: data, summary: summary)
    }
}
