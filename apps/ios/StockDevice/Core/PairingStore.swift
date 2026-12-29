import Foundation
#if canImport(Security)
import Security
#endif

protocol SDPairingDataStorage {
    func loadPairingData() throws -> Data?
    func savePairingData(_ data: Data) throws
    func deletePairingData() throws
}

enum SDPairingStorageError: LocalizedError {
    case keychain(Int32)
    case missing

    var errorDescription: String? {
        switch self {
        case .keychain: return "Could not access the pairing record in Keychain."
        case .missing: return "No pairing record is stored."
        }
    }
}

/// Raw pairing bytes live in a non-synchronizing, ThisDeviceOnly Keychain item.
/// No pairing field is ever written to UserDefaults or log output.
final class SDKeychainPairingStorage: SDPairingDataStorage {
    private let service = "local.ipalab.stockdevice.pairing"
    private let account = "rppairing"

    #if canImport(Security)
    private var baseQuery: [String: Any] {
        [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
            kSecAttrSynchronizable as String: false,
        ]
    }
    #endif

    func loadPairingData() throws -> Data? {
        #if canImport(Security)
        var query = baseQuery
        query[kSecReturnData as String] = true
        query[kSecMatchLimit as String] = kSecMatchLimitOne
        var result: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &result)
        if status == errSecItemNotFound { return nil }
        guard status == errSecSuccess, let data = result as? Data else {
            throw SDPairingStorageError.keychain(status)
        }
        return data
        #else
        return nil
        #endif
    }

    func savePairingData(_ data: Data) throws {
        #if canImport(Security)
        let attributes: [String: Any] = [
            kSecValueData as String: data,
            kSecAttrAccessible as String: kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly,
        ]
        let updateStatus = SecItemUpdate(baseQuery as CFDictionary, attributes as CFDictionary)
        if updateStatus == errSecSuccess { return }
        guard updateStatus == errSecItemNotFound else {
            throw SDPairingStorageError.keychain(updateStatus)
        }
        var add = baseQuery
        attributes.forEach { add[$0] = $1 }
        add[kSecAttrSynchronizable as String] = false
        let addStatus = SecItemAdd(add as CFDictionary, nil)
        guard addStatus == errSecSuccess else {
            throw SDPairingStorageError.keychain(addStatus)
        }
        #else
        _ = data
        throw SDPairingStorageError.keychain(-4)
        #endif
    }

    func deletePairingData() throws {
        #if canImport(Security)
        let status = SecItemDelete(baseQuery as CFDictionary)
        guard status == errSecSuccess || status == errSecItemNotFound else {
            throw SDPairingStorageError.keychain(status)
        }
        #endif
    }
}

/// Testable, non-observable pairing store. The SwiftUI layer observes the
/// coordinator after calling these methods.
final class SDPairingRecordStore {
    private let storage: SDPairingDataStorage
    private(set) var current: SDPairingRecord?

    init(storage: SDPairingDataStorage = SDKeychainPairingStorage()) {
        self.storage = storage
        reload()
    }

    func reload() {
        guard let data = try? storage.loadPairingData(), !data.isEmpty else {
            current = nil
            return
        }
        current = try? SDPairingParser.parse(data)
    }

    @discardableResult
    func importData(_ data: Data) throws -> SDPairingRecord {
        let record = try SDPairingParser.parse(data)
        try storage.savePairingData(record.data)
        current = record
        return record
    }

    func remove() throws {
        try storage.deletePairingData()
        current = nil
    }
}

/// In-memory storage for tests and previews.
final class SDMemoryPairingStorage: SDPairingDataStorage {
    var data: Data?
    func loadPairingData() throws -> Data? { data }
    func savePairingData(_ data: Data) throws { self.data = data }
    func deletePairingData() throws { data = nil }
}
