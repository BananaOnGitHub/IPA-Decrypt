import Foundation
#if canImport(Security)
import Security
#endif

enum SDProvisioningProfileError: LocalizedError, Equatable {
    case missingPlist
    case malformedPlist
    case missingField(String)
    case expired
    case notDevelopment
    case teamMismatch
    case bundleIdentifierMismatch(String)

    var errorDescription: String? {
        switch self {
        case .missingPlist: return "The provisioning profile contains no plist."
        case .malformedPlist: return "The provisioning profile plist is malformed."
        case .missingField(let name): return "The provisioning profile is missing \(name)."
        case .expired: return "The provisioning profile has expired."
        case .notDevelopment: return "The provisioning profile is not a development profile (get-task-allow is off)."
        case .teamMismatch: return "The provisioning profile has no usable team identifier."
        case .bundleIdentifierMismatch(let expected):
            return "The provisioning profile does not permit the helper bundle identifier \(expected)."
        }
    }
}

/// The non-secret fields needed to validate and apply an iOS development
/// provisioning profile. The original CMS blob remains in `rawData`.
struct SDProvisioningProfile: Equatable {
    let uuid: String
    let name: String
    let teamIdentifier: String
    let applicationIdentifier: String
    let expirationDate: Date
    let getTaskAllow: Bool
    let provisionedDeviceCount: Int?
    let rawData: Data

    var isWildcard: Bool { applicationIdentifier.hasSuffix(".*") }

    func isExpired(at date: Date = Date()) -> Bool { expirationDate <= date }

    func allows(bundleIdentifier: String) -> Bool {
        guard !bundleIdentifier.isEmpty,
              bundleIdentifier.range(of: #"^[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+$"#, options: .regularExpression) != nil else {
            return false
        }
        if isWildcard {
            return applicationIdentifier == "\(teamIdentifier).*"
        }
        return applicationIdentifier == "\(teamIdentifier).\(bundleIdentifier)"
    }

    /// Returns the only permissible helper bundle identifier. Wildcard profiles
    /// take the caller's preference, or the supplied conservative default.
    func resolvedBundleIdentifier(preference: String?, default fallback: String = "local.ipalab.stockhelper") throws -> String {
        if !isWildcard {
            let explicit = requestedSuffix
            guard !explicit.isEmpty else { throw SDProvisioningProfileError.missingField("application-identifier") }
            return explicit
        }
        let candidate = (preference?.trimmingCharacters(in: .whitespacesAndNewlines)).flatMap { $0.isEmpty ? nil : $0 } ?? fallback
        guard allows(bundleIdentifier: candidate) else {
            throw SDProvisioningProfileError.bundleIdentifierMismatch(candidate)
        }
        return candidate
    }

    private var requestedSuffix: String {
        let prefix = teamIdentifier + "."
        guard applicationIdentifier.hasPrefix(prefix) else { return "" }
        return String(applicationIdentifier.dropFirst(prefix.count))
    }

    static func parse(_ data: Data) throws -> SDProvisioningProfile {
        guard !data.isEmpty else { throw SDProvisioningProfileError.missingPlist }
        // CMS SignedData carries the profile as an embedded XML property list.
        guard let start = data.range(of: Data("<?xml".utf8)),
              let end = data[start.lowerBound...].range(of: Data("</plist>".utf8)) else {
            throw SDProvisioningProfileError.missingPlist
        }
        let xml = data.subdata(in: start.lowerBound..<end.upperBound)
        let object: Any
        do {
            object = try PropertyListSerialization.propertyList(from: xml, options: [], format: nil)
        } catch {
            throw SDProvisioningProfileError.malformedPlist
        }
        guard let dictionary = object as? [String: Any] else {
            throw SDProvisioningProfileError.malformedPlist
        }
        guard let uuid = dictionary["UUID"] as? String, !uuid.isEmpty else {
            throw SDProvisioningProfileError.missingField("UUID")
        }
        guard let name = dictionary["Name"] as? String else {
            throw SDProvisioningProfileError.missingField("Name")
        }
        guard let teams = dictionary["TeamIdentifier"] as? [String],
              let team = teams.first(where: { !$0.isEmpty }) else {
            throw SDProvisioningProfileError.teamMismatch
        }
        guard let expiration = dictionary["ExpirationDate"] as? Date else {
            throw SDProvisioningProfileError.missingField("ExpirationDate")
        }
        guard let entitlements = dictionary["Entitlements"] as? [String: Any],
              let identifier = entitlements["application-identifier"] as? String,
              !identifier.isEmpty else {
            throw SDProvisioningProfileError.missingField("Entitlements.application-identifier")
        }
        let allow = entitlements["get-task-allow"] as? Bool ?? false
        let deviceCount = (dictionary["ProvisionedDevices"] as? [String])?.count
        return SDProvisioningProfile(
            uuid: uuid,
            name: name,
            teamIdentifier: team,
            applicationIdentifier: identifier,
            expirationDate: expiration,
            getTaskAllow: allow,
            provisionedDeviceCount: deviceCount,
            rawData: data
        )
    }

    func validateDevelopment(at date: Date = Date()) throws {
        guard !isExpired(at: date) else { throw SDProvisioningProfileError.expired }
        guard getTaskAllow else { throw SDProvisioningProfileError.notDevelopment }
        guard !teamIdentifier.isEmpty else { throw SDProvisioningProfileError.teamMismatch }
        guard allows(bundleIdentifier: resolvedExplicitOrFallback) || isWildcard else {
            throw SDProvisioningProfileError.missingField("application-identifier")
        }
    }

    private var resolvedExplicitOrFallback: String {
        isWildcard ? "local.ipalab.stockhelper" : requestedSuffix
    }
}

/// Development signing material for the helper. The password is intentionally
/// kept out of `CustomStringConvertible`/debug descriptions.
struct SDHelperSigningMaterial {
    let p12URL: URL
    let profileURL: URL
    let password: String
    let profile: SDProvisioningProfile
    let bundleIdentifier: String
}

protocol SDSigningSecretStorage {
    func loadPassword() throws -> String?
    func savePassword(_ value: String) throws
    func loadBundleIDPreference() throws -> String?
    func saveBundleIDPreference(_ value: String?) throws
    func deleteAll() throws
}

/// Keychain implementation for the p12 password and bundle-id preference.
final class SDKeychainSigningSecretStorage: SDSigningSecretStorage {
    private let service = "local.ipalab.stockdevice.signing"
    private let passwordAccount = "p12-password"
    private let bundleAccount = "bundle-id-preference"

    #if canImport(Security)
    private func query(_ account: String) -> [String: Any] {
        [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
            kSecAttrSynchronizable as String: false,
        ]
    }
    #endif

    private func load(_ account: String) throws -> String? {
        #if canImport(Security)
        var query = query(account)
        query[kSecReturnData as String] = true
        query[kSecMatchLimit as String] = kSecMatchLimitOne
        var result: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &result)
        if status == errSecItemNotFound { return nil }
        guard status == errSecSuccess, let data = result as? Data else {
            throw SDPairingStorageError.keychain(status)
        }
        return String(data: data, encoding: .utf8)
        #else
        _ = account
        return nil
        #endif
    }

    private func save(_ value: String?, account: String) throws {
        #if canImport(Security)
        let query = query(account)
        guard let value, let data = value.data(using: .utf8) else {
            let status = SecItemDelete(query as CFDictionary)
            guard status == errSecSuccess || status == errSecItemNotFound else {
                throw SDPairingStorageError.keychain(status)
            }
            return
        }
        let attributes: [String: Any] = [
            kSecValueData as String: data,
            kSecAttrAccessible as String: kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly,
        ]
        let updateStatus = SecItemUpdate(query as CFDictionary, attributes as CFDictionary)
        if updateStatus == errSecSuccess { return }
        guard updateStatus == errSecItemNotFound else {
            throw SDPairingStorageError.keychain(updateStatus)
        }
        var add = query
        attributes.forEach { add[$0] = $1 }
        add[kSecAttrSynchronizable as String] = false
        let addStatus = SecItemAdd(add as CFDictionary, nil)
        guard addStatus == errSecSuccess else {
            throw SDPairingStorageError.keychain(addStatus)
        }
        #else
        _ = value
        _ = account
        #endif
    }

    func loadPassword() throws -> String? { try load(passwordAccount) }
    func savePassword(_ value: String) throws { try save(value, account: passwordAccount) }
    func loadBundleIDPreference() throws -> String? { try load(bundleAccount) }
    func saveBundleIDPreference(_ value: String?) throws { try save(value, account: bundleAccount) }
    func deleteAll() throws {
        try savePassword("")
        try saveBundleIDPreference(nil)
    }
}

final class SDMemorySigningSecretStorage: SDSigningSecretStorage {
    var password: String?
    var bundleID: String?
    func loadPassword() throws -> String? { password }
    func savePassword(_ value: String) throws { password = value }
    func loadBundleIDPreference() throws -> String? { bundleID }
    func saveBundleIDPreference(_ value: String?) throws { bundleID = value }
    func deleteAll() throws { password = nil; bundleID = nil }
}

/// Persists p12/profile under Application Support with complete file protection.
/// A file watcher is unnecessary: the coordinator reloads after UI mutations.
final class SDSigningStore {
    private let directory: URL
    private let secrets: SDSigningSecretStorage
    private let fileManager: FileManager
    private var p12URL: URL { directory.appendingPathComponent("helper-signing.p12") }
    private var profileURL: URL { directory.appendingPathComponent("helper.mobileprovision") }

    init(
        directory: URL? = nil,
        secrets: SDSigningSecretStorage = SDKeychainSigningSecretStorage(),
        fileManager: FileManager = .default
    ) {
        self.directory = directory ?? fileManager.urls(for: .applicationSupportDirectory, in: .userDomainMask)[0]
            .appendingPathComponent("IPALab", isDirectory: true)
            .appendingPathComponent("StockDevice", isDirectory: true)
            .appendingPathComponent("Signing", isDirectory: true)
        self.secrets = secrets
        self.fileManager = fileManager
    }

    func load(at date: Date = Date()) throws -> SDHelperSigningMaterial? {
        guard fileManager.fileExists(atPath: p12URL.path),
              fileManager.fileExists(atPath: profileURL.path),
              let password = try secrets.loadPassword() else { return nil }
        let p12 = try Data(contentsOf: p12URL)
        let profileData = try Data(contentsOf: profileURL)
        guard !p12.isEmpty, !profileData.isEmpty else { return nil }
        let profile = try SDProvisioningProfile.parse(profileData)
        try profile.validateDevelopment(at: date)
        let preference = try secrets.loadBundleIDPreference()
        let bundleID = try profile.resolvedBundleIdentifier(preference: preference)
        return SDHelperSigningMaterial(
            p12URL: p12URL,
            profileURL: profileURL,
            password: password,
            profile: profile,
            bundleIdentifier: bundleID
        )
    }

    @discardableResult
    func save(
        p12Data: Data,
        password: String,
        profileData: Data,
        bundleIDPreference: String? = nil,
        at date: Date = Date()
    ) throws -> SDHelperSigningMaterial {
        guard !p12Data.isEmpty else {
            throw SDProvisioningProfileError.missingField("p12 certificate")
        }
        let profile = try SDProvisioningProfile.parse(profileData)
        try profile.validateDevelopment(at: date)
        let candidate = bundleIDPreference?.trimmingCharacters(in: .whitespacesAndNewlines)
        if let candidate, !candidate.isEmpty, !profile.allows(bundleIdentifier: candidate) {
            throw SDProvisioningProfileError.bundleIdentifierMismatch(candidate)
        }
        let resolved = try profile.resolvedBundleIdentifier(preference: candidate)
        try fileManager.createDirectory(at: directory, withIntermediateDirectories: true)
        try p12Data.write(to: p12URL, options: [.atomic, .completeFileProtection])
        try profileData.write(to: profileURL, options: [.atomic, .completeFileProtection])
        try excludeFromBackup(p12URL)
        try excludeFromBackup(profileURL)
        try secrets.savePassword(password)
        try secrets.saveBundleIDPreference(candidate)
        return SDHelperSigningMaterial(
            p12URL: p12URL,
            profileURL: profileURL,
            password: password,
            profile: profile,
            bundleIdentifier: resolved
        )
    }

    func remove() throws {
        try? fileManager.removeItem(at: p12URL)
        try? fileManager.removeItem(at: profileURL)
        try secrets.deleteAll()
    }

    private func excludeFromBackup(_ url: URL) throws {
        var item = URL(fileURLWithPath: url.path)
        var values = URLResourceValues()
        values.isExcludedFromBackup = true
        try item.setResourceValues(values)
    }
}
