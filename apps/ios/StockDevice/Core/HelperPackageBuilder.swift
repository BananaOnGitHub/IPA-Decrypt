import Foundation
#if canImport(CryptoKit)
import CryptoKit
#endif
import ZIPFoundation

protocol SDHelperSigner {
    /// Signs the extracted `Payload/*.app` in `folder` in place.
    func sign(folder: URL, material: SDHelperSigningMaterial) throws
}

#if canImport(ZSign)
import ZSign

struct SDZSignHelperSigner: SDHelperSigner {
    func sign(folder: URL, material: SDHelperSigningMaterial) throws {
        let result = folder.path.withCString { folderPath in
            material.p12URL.path.withCString { p12Path in
                material.profileURL.path.withCString { profilePath in
                    material.password.withCString { password in
                        zsign(folderPath, p12Path, p12Path, profilePath, password)
                    }
                }
            }
        }
        guard result == 0 else {
            throw SDHelperPackageError.signingFailed(Int(result))
        }
    }
}
#endif

enum SDHelperPackageError: LocalizedError, Equatable {
    case templateMissing
    case invalidTemplate(String)
    case invalidInfoPlist
    case signingFailed(Int)
    case verificationFailed(String)
    case targetAppMissing
    case targetPayloadChanged

    var errorDescription: String? {
        switch self {
        case .templateMissing: return "StockDeviceHelper.ipa is missing from this app."
        case .invalidTemplate(let reason): return "The helper template is invalid: \(reason)."
        case .invalidInfoPlist: return "The helper template Info.plist is invalid."
        case .signingFailed(let code): return "The helper signer returned \(code)."
        case .verificationFailed(let reason): return "The signed helper did not pass verification: \(reason)."
        case .targetAppMissing: return "The encrypted IPA has no single Payload/*.app."
        case .targetPayloadChanged: return "Helper signing modified the embedded target app."
        }
    }
}

struct SDPreparedHelper: Equatable {
    let ipaURL: URL
    let bundleIdentifier: String
    let request: SDHelperRequest
    let size: Int64
    let sha256: String
    let embeddedPayloadSHA256: String?
}

enum SDHashing {
    static func sha256Hex(_ data: Data) -> String {
        #if canImport(CryptoKit)
        return SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined()
        #else
        return SDSHA256.hash(data).map { String(format: "%02x", $0) }.joined()
        #endif
    }

    static func sha256Hex(fileAt url: URL) throws -> String {
        let handle = try FileHandle(forReadingFrom: url)
        defer { try? handle.close() }
        #if canImport(CryptoKit)
        var hasher = SHA256()
        while let chunk = try handle.read(upToCount: 1_048_576), !chunk.isEmpty {
            hasher.update(data: chunk)
        }
        return hasher.finalize().map { String(format: "%02x", $0) }.joined()
        #else
        var bytes = Data()
        while let chunk = try handle.read(upToCount: 1_048_576), !chunk.isEmpty {
            bytes.append(chunk)
        }
        return SDSHA256.hash(bytes).map { String(format: "%02x", $0) }.joined()
        #endif
    }
}

#if !canImport(CryptoKit)
/// Small FIPS 180-4 fallback used only by non-Apple command-line tests.
private enum SDSHA256 {
    private static let k: [UInt32] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
        0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
        0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
        0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
        0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
        0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
        0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
    ]

    static func hash(_ input: Data) -> [UInt8] {
        var message = Array(input)
        let bitLength = UInt64(message.count) * 8
        message.append(0x80)
        while message.count % 64 != 56 { message.append(0) }
        for shift in stride(from: 56, through: 0, by: -8) {
            message.append(UInt8(truncatingIfNeeded: bitLength >> UInt64(shift)))
        }
        var h: [UInt32] = [
            0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
            0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
        ]
        func rotr(_ x: UInt32, _ n: UInt32) -> UInt32 { (x >> n) | (x << (32 - n)) }
        for chunk in stride(from: 0, to: message.count, by: 64) {
            var w = [UInt32](repeating: 0, count: 64)
            for i in 0..<16 {
                let p = chunk + i * 4
                w[i] = UInt32(message[p]) << 24 | UInt32(message[p + 1]) << 16
                    | UInt32(message[p + 2]) << 8 | UInt32(message[p + 3])
            }
            for i in 16..<64 {
                let s0 = rotr(w[i - 15], 7) ^ rotr(w[i - 15], 18) ^ (w[i - 15] >> 3)
                let s1 = rotr(w[i - 2], 17) ^ rotr(w[i - 2], 19) ^ (w[i - 2] >> 10)
                w[i] = w[i - 16] &+ s0 &+ w[i - 7] &+ s1
            }
            var a = h[0], b = h[1], c = h[2], d = h[3], e = h[4], f = h[5], g = h[6], hh = h[7]
            for i in 0..<64 {
                let s1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25)
                let ch = (e & f) ^ (~e & g)
                let t1 = hh &+ s1 &+ ch &+ k[i] &+ w[i]
                let s0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22)
                let maj = (a & b) ^ (a & c) ^ (b & c)
                let t2 = s0 &+ maj
                hh = g; g = f; f = e; e = d &+ t1; d = c; c = b; b = a; a = t1 &+ t2
            }
            h[0] &+= a; h[1] &+= b; h[2] &+= c; h[3] &+= d
            h[4] &+= e; h[5] &+= f; h[6] &+= g; h[7] &+= hh
        }
        return h.flatMap { word in [24, 16, 8, 0].map { UInt8(truncatingIfNeeded: word >> UInt32($0)) } }
    }
}
#endif

/// Produces a per-run helper IPA without changing the installed host app.
/// A fresh bundle identifier is taken from the validated development profile,
/// the embedded request is replaced, the helper is signed in place, and only
/// then is the output archive created.
struct SDHelperPackageBuilder {
    let templateURL: URL
    let signer: SDHelperSigner
    private let fileManager = FileManager.default

    static func bundledTemplate(in bundle: Bundle = .main) throws -> URL {
        guard let url = bundle.url(forResource: "StockDeviceHelper", withExtension: "ipa") else {
            throw SDHelperPackageError.templateMissing
        }
        return url
    }

    static let embeddedPayloadDirectory = "EmbeddedPayload"
    static let opaqueBundleSuffix = ".fpbundle"

    /// Returns the Payload app directory basename without its `.app` suffix.
    static func targetAppName(inIPA url: URL) throws -> String {
        guard let archive = try? Archive(url: url, accessMode: .read, pathEncoding: nil) else {
            throw SDHelperPackageError.targetAppMissing
        }
        var found: String?
        for entry in archive {
            let components = entry.path.split(separator: "/")
            guard components.count >= 3, components[0] == "Payload", components[1].hasSuffix(".app") else { continue }
            let name = components[1].dropLast(4)
            if found == nil { found = String(name) }
            if found != String(name) { throw SDHelperPackageError.targetAppMissing }
        }
        guard let found, !found.isEmpty, !found.contains("\\"),
              found != ".", found != ".." else { throw SDHelperPackageError.targetAppMissing }
        return found
    }

    @discardableResult
    func prepare(
        signing: SDHelperSigningMaterial,
        request: SDHelperRequest,
        outputURL: URL,
        targetIPA: URL? = nil,
        verify: Bool = true,
        now: Date = Date()
    ) throws -> SDPreparedHelper {
        try signing.profile.validateDevelopment(at: now)
        guard signing.profile.allows(bundleIdentifier: signing.bundleIdentifier) else {
            throw SDProvisioningProfileError.bundleIdentifierMismatch(signing.bundleIdentifier)
        }
        guard fileManager.fileExists(atPath: templateURL.path) else {
            throw SDHelperPackageError.templateMissing
        }
        if fileManager.fileExists(atPath: outputURL.path) {
            try fileManager.removeItem(at: outputURL)
        }
        let work = fileManager.temporaryDirectory
            .appendingPathComponent("StockDevice-helper-\(UUID().uuidString)", isDirectory: true)
        try fileManager.createDirectory(at: work, withIntermediateDirectories: true)
        defer { try? fileManager.removeItem(at: work) }

        let unpacked = work.appendingPathComponent("unpacked", isDirectory: true)
        try fileManager.unzipItem(at: templateURL, to: unpacked)
        let app = try helperApp(in: unpacked)
        var embeddedPayloadBefore: String?
        let embeddedTarget: URL?
        if let targetIPA {
            guard request.mode == SDHelperProtocol.modeDecrypt,
                  let payloadName = request.payloadName, !payloadName.isEmpty else {
                throw SDHelperPackageError.invalidTemplate("decrypt request lacks payloadName")
            }
            let actualName = try Self.targetAppName(inIPA: targetIPA)
            guard actualName == payloadName else {
                throw SDHelperPackageError.invalidTemplate("payloadName does not match target app")
            }
            embeddedTarget = try embedTarget(targetIPA, appName: payloadName, helperApp: app, work: work)
            embeddedPayloadBefore = try hashTree(embeddedTarget!)
        } else {
            embeddedTarget = nil
        }
        let infoURL = app.appendingPathComponent("Info.plist")
        guard let infoData = try? Data(contentsOf: infoURL),
              var info = (try? PropertyListSerialization.propertyList(from: infoData, options: [], format: nil)) as? [String: Any] else {
            throw SDHelperPackageError.invalidInfoPlist
        }
        guard let executable = info["CFBundleExecutable"] as? String, !executable.isEmpty else {
            throw SDHelperPackageError.invalidInfoPlist
        }
        info["CFBundleIdentifier"] = signing.bundleIdentifier
        info[SDHelperProtocol.requestInfoPlistKey] = SDHelperProtocol.dictionary(for: request)
        let plistData: Data
        do {
            plistData = try PropertyListSerialization.data(fromPropertyList: info, format: .xml, options: 0)
        } catch {
            throw SDHelperPackageError.invalidInfoPlist
        }
        try plistData.write(to: infoURL, options: .atomic)
        try signing.profile.rawData.write(to: app.appendingPathComponent("embedded.mobileprovision"), options: .atomic)

        try signer.sign(folder: unpacked, material: signing)
        if let embeddedTarget, let before = embeddedPayloadBefore {
            let after = try hashTree(embeddedTarget)
            guard after == before else { throw SDHelperPackageError.targetPayloadChanged }
        }

        if verify {
            try SDHelperSignatureVerifier.verify(
                appURL: app,
                executableName: executable,
                signing: signing,
                request: request
            )
        }

        try fileManager.createDirectory(at: outputURL.deletingLastPathComponent(), withIntermediateDirectories: true)
        try fileManager.zipItem(
            at: unpacked,
            to: outputURL,
            shouldKeepParent: false,
            compressionMethod: .deflate
        )
        let values = try outputURL.resourceValues(forKeys: [.fileSizeKey])
        let prepared = SDPreparedHelper(
            ipaURL: outputURL,
            bundleIdentifier: signing.bundleIdentifier,
            request: request,
            size: Int64(values.fileSize ?? 0),
            sha256: try SDHashing.sha256Hex(fileAt: outputURL),
            embeddedPayloadSHA256: embeddedPayloadBefore
        )
        try verifyArchive(prepared)
        return prepared
    }

    private func embedTarget(_ ipa: URL, appName: String, helperApp app: URL, work: URL) throws -> URL {
        let extracted = work.appendingPathComponent("target", isDirectory: true)
        try fileManager.unzipItem(at: ipa, to: extracted)
        let payload = extracted.appendingPathComponent("Payload", isDirectory: true)
        let entries = try fileManager.contentsOfDirectory(
            at: payload, includingPropertiesForKeys: [.isDirectoryKey, .isSymbolicLinkKey], options: [.skipsHiddenFiles]
        )
        let apps = entries.filter {
            $0.pathExtension.lowercased() == "app" && (try? $0.resourceValues(forKeys: [.isDirectoryKey]).isDirectory) == true
        }
        guard apps.count == 1, let targetApp = apps.first else { throw SDHelperPackageError.targetAppMissing }
        let watch = targetApp.appendingPathComponent("Watch", isDirectory: true)
        if fileManager.fileExists(atPath: watch.path) { try fileManager.removeItem(at: watch) }
        try replicateSINF(in: targetApp)
        let destination = app.appendingPathComponent(Self.embeddedPayloadDirectory, isDirectory: true)
            .appendingPathComponent(appName, isDirectory: true)
        try fileManager.createDirectory(at: destination, withIntermediateDirectories: true)
        try copyEmbeddedChildren(from: targetApp, to: destination)
        return destination
    }

    /// `installd` normally copies the main SINF to every SinfReplicationPaths
    /// target. An embedded payload is not installed by installd, so reproduce
    /// that layout before making directory names opaque to the helper signer.
    private func replicateSINF(in app: URL) throws {
        let manifestURL = app.appendingPathComponent("SC_Info/Manifest.plist")
        guard let data = try? Data(contentsOf: manifestURL),
              let manifest = (try? PropertyListSerialization.propertyList(from: data, options: [], format: nil)) as? [String: Any],
              let sinfPaths = manifest["SinfPaths"] as? [String],
              let mainRelative = sinfPaths.first,
              let replications = manifest["SinfReplicationPaths"] as? [String] else { return }
        let mainSINF = app.appendingPathComponent(mainRelative)
        guard fileManager.fileExists(atPath: mainSINF.path), let bytes = try? Data(contentsOf: mainSINF) else { return }
        for relative in replications {
            guard !relative.hasPrefix("Watch/"), !relative.contains(".."), !relative.hasPrefix("/") else { continue }
            let dest = app.appendingPathComponent(relative)
            if !fileManager.fileExists(atPath: dest.path) {
                try fileManager.createDirectory(at: dest.deletingLastPathComponent(), withIntermediateDirectories: true)
                try bytes.write(to: dest, options: .atomic)
            }
        }
    }

    /// Directory suffixes are encoded so zsign does not recursively re-sign
    /// the embedded target's frameworks/extensions. The helper strips the
    /// suffix when building the output IPA.
    private func copyEmbeddedChildren(from source: URL, to destination: URL) throws {
        let children = try fileManager.contentsOfDirectory(
            at: source,
            includingPropertiesForKeys: [.isDirectoryKey, .isSymbolicLinkKey],
            options: []
        ).sorted { $0.lastPathComponent < $1.lastPathComponent }
        for child in children {
            let values = try child.resourceValues(forKeys: [.isDirectoryKey, .isSymbolicLinkKey])
            if values.isSymbolicLink == true {
                let target = try fileManager.destinationOfSymbolicLink(atPath: child.path)
                let opaqueTarget = target.split(separator: "/", omittingEmptySubsequences: false)
                    .map { Self.opaqueBundleName(String($0)) }.joined(separator: "/")
                try fileManager.createSymbolicLink(
                    atPath: destination.appendingPathComponent(Self.opaqueBundleName(child.lastPathComponent)).path,
                    withDestinationPath: opaqueTarget
                )
            } else if values.isDirectory == true {
                let next = destination.appendingPathComponent(Self.opaqueBundleName(child.lastPathComponent), isDirectory: true)
                try fileManager.createDirectory(at: next, withIntermediateDirectories: true)
                try copyEmbeddedChildren(from: child, to: next)
            } else {
                try fileManager.copyItem(
                    at: child,
                    to: destination.appendingPathComponent(Self.opaqueBundleName(child.lastPathComponent))
                )
            }
        }
    }

    private static func opaqueBundleName(_ name: String) -> String {
        // zsign recursively finds nested bundles by directory suffix and, in
        // the pinned implementation, collects every regular file ending in
        // `.dylib` from anywhere in the tree. Make both opaque while signing.
        let suffixes = [".app", ".appex", ".framework", ".xctest", ".dylib"]
        return suffixes.contains(where: { name.hasSuffix($0) }) ? name + opaqueBundleSuffix : name
    }

    /// Exact content hash of every regular file, plus directory and symlink
    /// names. Used to prove helper signing left the embedded target untouched.
    private func hashTree(_ root: URL) throws -> String {
        var records: [String] = []
        let keys: [URLResourceKey] = [.isDirectoryKey, .isSymbolicLinkKey, .isRegularFileKey]
        guard let enumerator = fileManager.enumerator(
            at: root, includingPropertiesForKeys: keys, options: [], errorHandler: { _, _ in true }
        ) else { throw SDHelperPackageError.targetPayloadChanged }
        for case let url as URL in enumerator {
            let relative = String(url.path.dropFirst(root.path.count).drop(while: { $0 == "/" }))
            let values = try url.resourceValues(forKeys: Set(keys))
            if values.isSymbolicLink == true {
                let target = try fileManager.destinationOfSymbolicLink(atPath: url.path)
                records.append("L \(relative) -> \(target)")
            } else if values.isDirectory == true {
                records.append("D \(relative)")
            } else if values.isRegularFile == true {
                let values = try url.resourceValues(forKeys: [.fileSizeKey])
                records.append("F \(relative) \(values.fileSize ?? 0) \(try SDHashing.sha256Hex(fileAt: url))")
            }
        }
        return SDHashing.sha256Hex(Data(records.sorted().joined(separator: "\n").utf8))
    }

    private func helperApp(in unpacked: URL) throws -> URL {
        let payload = unpacked.appendingPathComponent("Payload", isDirectory: true)
        guard let entries = try? fileManager.contentsOfDirectory(
            at: payload,
            includingPropertiesForKeys: [.isDirectoryKey, .isSymbolicLinkKey],
            options: [.skipsHiddenFiles]
        ) else {
            throw SDHelperPackageError.invalidTemplate("Payload is missing")
        }
        let apps = try entries.filter { entry in
            let values = try entry.resourceValues(forKeys: [.isDirectoryKey, .isSymbolicLinkKey])
            return entry.pathExtension.lowercased() == "app"
                && values.isDirectory == true
                && values.isSymbolicLink != true
        }
        guard apps.count == 1, let app = apps.first else {
            throw SDHelperPackageError.invalidTemplate("expected exactly one Payload/*.app")
        }
        return app
    }

    private func verifyArchive(_ prepared: SDPreparedHelper) throws {
        guard let archive = try? Archive(url: prepared.ipaURL, accessMode: .read, pathEncoding: nil) else {
            throw SDHelperPackageError.verificationFailed("output is not a readable ZIP")
        }
        guard archive.contains(where: { $0.path.hasPrefix("Payload/") && $0.path.contains(".app/") }) else {
            throw SDHelperPackageError.verificationFailed("output lacks Payload/*.app")
        }
        guard archive.contains(where: { $0.path.contains(".app/embedded.mobileprovision") }) else {
            throw SDHelperPackageError.verificationFailed("output lacks the applied provisioning profile")
        }
        guard archive.contains(where: { $0.path.contains(".app/_CodeSignature/CodeResources") }) else {
            throw SDHelperPackageError.verificationFailed("output lacks CodeResources")
        }
        guard prepared.sha256.count == 64, prepared.size > 0 else {
            throw SDHelperPackageError.verificationFailed("output digest is invalid")
        }
    }
}

/// Structural verification of the signed package before it is sent to the
/// device. `installd` remains the authority on whether Apple accepts the
/// certificate/profile/signature chain.
enum SDHelperSignatureVerifier {
    static func verify(
        appURL: URL,
        executableName: String,
        signing: SDHelperSigningMaterial,
        request: SDHelperRequest
    ) throws {
        let infoURL = appURL.appendingPathComponent("Info.plist")
        guard let data = try? Data(contentsOf: infoURL),
              let info = (try? PropertyListSerialization.propertyList(from: data, options: [], format: nil)) as? [String: Any] else {
            throw SDHelperPackageError.verificationFailed("Info.plist is unreadable")
        }
        guard info["CFBundleIdentifier"] as? String == signing.bundleIdentifier else {
            throw SDHelperPackageError.verificationFailed("bundle identifier does not match")
        }
        guard SDHelperProtocol.request(from: info) == request else {
            throw SDHelperPackageError.verificationFailed("embedded request does not match")
        }
        let profileURL = appURL.appendingPathComponent("embedded.mobileprovision")
        guard let appliedProfile = try? Data(contentsOf: profileURL),
              (try? SDProvisioningProfile.parse(appliedProfile))?.uuid == signing.profile.uuid else {
            throw SDHelperPackageError.verificationFailed("embedded provisioning profile does not match")
        }
        let resources = appURL.appendingPathComponent("_CodeSignature/CodeResources")
        guard let codeResources = try? Data(contentsOf: resources), !codeResources.isEmpty else {
            throw SDHelperPackageError.verificationFailed("CodeResources is missing")
        }
        let executable = appURL.appendingPathComponent(executableName)
        guard machOHasCodeSignature(at: executable) else {
            throw SDHelperPackageError.verificationFailed("helper executable lacks LC_CODE_SIGNATURE")
        }
    }

    /// Thin arm64 or universal arm64 helper executables. Reads only load
    /// commands; full certificate validation is performed by iOS at install.
    static func machOHasCodeSignature(at url: URL) -> Bool {
        guard let data = try? Data(contentsOf: url), data.count >= 32 else { return false }
        func u32(_ offset: Int, _ big: Bool = false) -> UInt32? {
            guard offset >= 0, offset + 4 <= data.count else { return nil }
            let value = data.withUnsafeBytes { raw -> UInt32 in
                var result: UInt32 = 0
                for index in 0..<4 {
                    result = (result << 8) | UInt32(raw[offset + index])
                }
                return result
            }
            return big ? value : value.byteSwapped
        }
        let magicBE = u32(0, true)
        var slices: [(offset: Int, size: Int)] = []
        if magicBE == 0xcafebabe || magicBE == 0xcafebabf {
            guard let count = u32(4, true), count > 0, count < 32 else { return false }
            let wide = magicBE == 0xcafebabf
            let entry = wide ? 32 : 20
            for index in 0..<Int(count) {
                let base = 8 + index * entry
                guard let cpu = u32(base, true), cpu == 0x0100000c,
                      let offset = u32(base + 8, true),
                      let size = u32(base + (wide ? 16 : 12), true) else { continue }
                slices.append((Int(offset), Int(size)))
            }
        } else if let magic = u32(0, false), magic == 0xfeedfacf || magic == 0xfeedface {
            guard let cpu = u32(4), cpu == 0x0100000c else { return false }
            slices.append((0, data.count))
        } else {
            return false
        }
        guard !slices.isEmpty else { return false }
        func sliceSigned(_ slice: (offset: Int, size: Int)) -> Bool {
            guard slice.size >= 32,
                  let magic = u32(slice.offset), magic == 0xfeedfacf,
                  let commandCount = u32(slice.offset + 16),
                  let commandBytes = u32(slice.offset + 20) else { return false }
            var cursor = slice.offset + 32
            let end = cursor + Int(commandBytes)
            guard end <= slice.offset + slice.size else { return false }
            for _ in 0..<Int(commandCount) {
                guard cursor + 8 <= end,
                      let command = u32(cursor),
                      let size = u32(cursor + 4), size >= 8,
                      cursor + Int(size) <= end else { return false }
                if command == 0x1d { return true }
                cursor += Int(size)
            }
            return false
        }
        return slices.allSatisfy(sliceSigned)
    }
}
