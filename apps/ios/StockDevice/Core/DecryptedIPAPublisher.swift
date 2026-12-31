import Foundation
import ZIPFoundation

enum SDDecryptedIPAPublisherError: LocalizedError {
    case sourceUnavailable
    case duplicateEntry(String)
    case checksum(String)
    case missingOutputApp(String)

    var errorDescription: String? {
        switch self {
        case .sourceUnavailable: return "A source IPA could not be read for publishing."
        case .duplicateEntry(let path): return "The decrypted IPA contains a duplicate path: \(path)."
        case .checksum(let path): return "ZIP CRC verification failed for \(path)."
        case .missingOutputApp(let name): return "The helper output contains no Payload/\(name).app."
        }
    }
}

/// Combines the helper's decrypted app payload with every non-app member of the
/// original IPA (iTunesMetadata.plist, META-INF, etc.). This preserves default
/// credential-backend output semantics while retaining the original package's
/// store metadata and license files.
enum SDDecryptedIPAPublisher {
    static func publish(
        helperIPA: URL,
        originalIPA: URL,
        appName: String,
        destination: URL
    ) throws -> (size: Int64, sha256: String) {
        guard let helper = try? Archive(url: helperIPA, accessMode: .read, pathEncoding: nil),
              let original = try? Archive(url: originalIPA, accessMode: .read, pathEncoding: nil) else {
            throw SDDecryptedIPAPublisherError.sourceUnavailable
        }
        let fileManager = FileManager.default
        let appRoot = "Payload/\(appName).app"
        let prefix = appRoot + "/"
        func normalized(_ path: String) -> String {
            var value = path
            while value.hasSuffix("/") && value.count > 1 { value.removeLast() }
            return value
        }
        func isAppContent(_ path: String) -> Bool {
            let value = normalized(path)
            return value == appRoot || value.hasPrefix(prefix)
        }
        func isLicenseMember(_ path: String) -> Bool {
            path.split(separator: "/").contains("SC_Info")
        }
        guard helper.contains(where: { entry in
            entry.path.hasPrefix(prefix) && !entry.path.hasSuffix("/")
        }) else {
            throw SDDecryptedIPAPublisherError.missingOutputApp(appName)
        }

        let parent = destination.deletingLastPathComponent()
        try fileManager.createDirectory(at: parent, withIntermediateDirectories: true)
        let staging = parent.appendingPathComponent(".publish-\(UUID().uuidString)", isDirectory: true)
        try fileManager.createDirectory(at: staging, withIntermediateDirectories: true)
        defer { try? fileManager.removeItem(at: staging) }
        let result = staging.appendingPathComponent("result.ipa")
        let output = try Archive(url: result, accessMode: .create, pathEncoding: nil)
        let stagedMember = staging.appendingPathComponent("member")
        var seen = Set<String>()

        func add(_ entry: Entry, from archive: Archive) throws {
            let key = normalized(entry.path)
            guard seen.insert(key).inserted else {
                throw SDDecryptedIPAPublisherError.duplicateEntry(entry.path)
            }
            if entry.type == .symlink {
                var target = Data()
                let checksum = try archive.extract(entry) { target.append($0) }
                guard checksum == entry.checksum else {
                    throw SDDecryptedIPAPublisherError.checksum(entry.path)
                }
                try output.addEntry(with: entry.path, type: .symlink, uncompressedSize: Int64(target.count)) { position, size in
                    target.subdata(in: Int(position)..<(Int(position) + size))
                }
                return
            }
            try? fileManager.removeItem(at: stagedMember)
            let checksum = try archive.extract(entry, to: stagedMember)
            guard checksum == entry.checksum else {
                throw SDDecryptedIPAPublisherError.checksum(entry.path)
            }
            if entry.type == .directory {
                try output.addEntry(with: entry.path, type: .directory, uncompressedSize: Int64(0)) { _, _ in Data() }
            } else {
                let handle = try FileHandle(forReadingFrom: stagedMember)
                defer { try? handle.close() }
                let size = Int64(entry.uncompressedSize)
                let date = entry.fileAttributes[.modificationDate] as? Date ?? .now
                let permissions = entry.fileAttributes[.posixPermissions] as? UInt16
                try output.addEntry(
                    with: entry.path, type: .file, uncompressedSize: size,
                    modificationDate: date, permissions: permissions, compressionMethod: .deflate
                ) { position, count in
                    try handle.seek(toOffset: UInt64(position))
                    return try handle.read(upToCount: count) ?? Data()
                }
            }
        }

        // Original non-app files and all SC_Info licenses. The helper cannot
        // rely on reading SC_Info from its own installed bundle under iOS
        // sandbox policy, so licenses come verbatim from the original IPA.
        for entry in original where !isAppContent(entry.path) || isLicenseMember(entry.path) {
            if normalized(entry.path) == "Payload" && entry.type != .directory { continue }
            try add(entry, from: original)
        }
        // Decrypted app tree from the helper; original Payload/ and SC_Info
        // members were added above.
        for entry in helper where isAppContent(entry.path) && !isLicenseMember(entry.path) {
            try add(entry, from: helper)
        }

        if fileManager.fileExists(atPath: destination.path) {
            try fileManager.removeItem(at: destination)
        }
        try fileManager.moveItem(at: result, to: destination)
        let size = Int64((try destination.resourceValues(forKeys: [.fileSizeKey])).fileSize ?? 0)
        let digest = try SDHashing.sha256Hex(fileAt: destination)
        return (size, digest)
    }
}
