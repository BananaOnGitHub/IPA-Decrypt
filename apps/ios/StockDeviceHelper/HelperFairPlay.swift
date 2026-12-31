import Foundation
import Darwin
import CryptoKit
import ZIPFoundation

enum HelperDecryptError: LocalizedError {
    case missingRequestField(String)
    case missingEmbeddedPayload(String)
    case noEncryptedSlices
    case unsupportedArchitecture(String)
    case malformedMachO(String)
    case mapFailed(String, Int32)
    case fairPlayFailed(String, Int, Int32)
    case unchangedSlice(String)
    case outputPackage(String)

    var errorDescription: String? {
        switch self {
        case .missingRequestField(let name): return "Request is missing \(name)."
        case .missingEmbeddedPayload(let name): return "Embedded payload \(name) is missing."
        case .noEncryptedSlices: return "No encrypted arm64 Mach-O slices were found."
        case .unsupportedArchitecture(let detail): return "Unsupported encrypted Mach-O: \(detail)."
        case .malformedMachO(let detail): return "Malformed Mach-O: \(detail)."
        case .mapFailed(let path, let code): return "mmap failed for \(path): errno \(code)."
        case .fairPlayFailed(let path, let code, let err): return "mremap_encrypted failed for \(path): return \(code), errno \(err)."
        case .unchangedSlice(let path): return "FairPlay returned success but bytes did not change for \(path)."
        case .outputPackage(let reason): return "Could not package decrypted output: \(reason)."
        }
    }
}

struct HelperSliceReport: Codable {
    let cpuType: UInt32
    let cpuSubtype: UInt32
    let cryptOffset: Int
    let cryptSize: Int
    let changedBytes: Int
    let entropyBefore: Double
    let entropyAfter: Double
}

struct HelperFileReport: Codable {
    let path: String
    let slices: [HelperSliceReport]
}

struct HelperDecryptionReport: Codable {
    let protocolVersion: Int
    let jobID: String
    let payloadName: String
    let inputSHA256: String
    let outputName: String
    let completedAt: Date
    let encryptedSliceCount: Int
    let files: [HelperFileReport]
    let metadata: [String: String]?
}

private struct HelperEncryptedSlice {
    let cpu: UInt32
    let subtype: UInt32
    let sliceOffset: Int
    let cryptOffsetInSlice: Int
    let cryptSize: Int
    let cryptIDFileOffset: Int

    var cryptOffsetInFile: Int { sliceOffset + cryptOffsetInSlice }
}

private enum HelperMachO {
    static let cpuARM64: UInt32 = 0x0100000c
    static let pageSize = 4096

    static func hasMachOMagic(_ url: URL) -> Bool {
        guard let handle = try? FileHandle(forReadingFrom: url),
              let data = try? handle.read(upToCount: 4),
              data.count == 4 else { return false }
        try? handle.close()
        let le = u32(data, 0, false)
        let be = u32(data, 0, true)
        return [le, be].contains { [0xfeedface, 0xfeedfacf, 0xcefaedfe, 0xcffaedfe, 0xcafebabe, 0xcafebabf].contains($0) }
    }

    static func encryptedSlices(at url: URL) throws -> [HelperEncryptedSlice] {
        let data: Data
        do { data = try Data(contentsOf: url, options: .mappedIfSafe) }
        catch { throw HelperDecryptError.malformedMachO("cannot read \(url.lastPathComponent)") }
        guard data.count >= 4 else { throw HelperDecryptError.malformedMachO("too short") }
        let leMagic = u32(data, 0, false)
        let beMagic = u32(data, 0, true)

        var slices: [(base: Int, size: Int)] = []
        if beMagic == 0xcafebabe || beMagic == 0xcafebabf {
            guard let count = u32(data, 4, true), (1...32).contains(count) else {
                throw HelperDecryptError.malformedMachO("invalid fat header")
            }
            let wide = beMagic == 0xcafebabf
            let entrySize = wide ? 32 : 20
            guard data.count >= 8 + Int(count) * entrySize else {
                throw HelperDecryptError.malformedMachO("truncated fat table")
            }
            for index in 0..<Int(count) {
                let base = 8 + index * entrySize
                let offset: UInt64 = wide ? u64(data, base + 8, true) : UInt64(u32(data, base + 8, true) ?? 0)
                let size: UInt64 = wide ? u64(data, base + 16, true) : UInt64(u32(data, base + 12, true) ?? 0)
                guard offset <= UInt64(data.count), size <= UInt64(data.count) - offset else {
                    throw HelperDecryptError.malformedMachO("fat slice out of bounds")
                }
                slices.append((Int(offset), Int(size)))
            }
        } else if leMagic == 0xfeedfacf || leMagic == 0xfeedface {
            slices.append((0, data.count))
        } else if beMagic == 0xcffaedfe || beMagic == 0xcefaedfe {
            throw HelperDecryptError.unsupportedArchitecture("big-endian Mach-O")
        } else {
            return []
        }

        var result: [HelperEncryptedSlice] = []
        for slice in slices {
            guard slice.size >= 28 else { throw HelperDecryptError.malformedMachO("slice too short") }
            let magic = u32(data, slice.base, false)
            let is64 = magic == 0xfeedfacf
            guard magic == 0xfeedfacf || magic == 0xfeedface else {
                throw HelperDecryptError.unsupportedArchitecture("unexpected slice magic")
            }
            let headerSize = is64 ? 32 : 28
            guard slice.size >= headerSize,
                  let cpu = u32(data, slice.base + 4, false),
                  let subtype = u32(data, slice.base + 8, false),
                  let commandCount = u32(data, slice.base + 16, false),
                  let commandBytes = u32(data, slice.base + 20, false),
                  Int(commandBytes) <= slice.size - headerSize else {
                throw HelperDecryptError.malformedMachO("invalid load commands")
            }
            var cursor = slice.base + headerSize
            let end = cursor + Int(commandBytes)
            var sawEncryption = false
            for _ in 0..<Int(commandCount) {
                guard cursor + 8 <= end,
                      let command = u32(data, cursor, false),
                      let size = u32(data, cursor + 4, false),
                      size >= 8, cursor + Int(size) <= end else {
                    throw HelperDecryptError.malformedMachO("truncated load command")
                }
                if command == 0x2c || command == 0x21 {
                    guard !sawEncryption else { throw HelperDecryptError.malformedMachO("duplicate encryption command") }
                    sawEncryption = true
                    let minimum = command == 0x2c ? 24 : 20
                    guard size >= minimum,
                          let cryptOff = u32(data, cursor + 8, false),
                          let cryptSize = u32(data, cursor + 12, false),
                          let cryptID = u32(data, cursor + 16, false) else {
                        throw HelperDecryptError.malformedMachO("truncated encryption command")
                    }
                    if cryptID != 0 {
                        guard command == 0x2c, is64, cpu == cpuARM64 else {
                            throw HelperDecryptError.unsupportedArchitecture("encrypted non-arm64 or 32-bit slice in \(url.lastPathComponent)")
                        }
                        guard cryptSize > 0, Int(cryptOff) % pageSize == 0, Int(cryptSize) % pageSize == 0,
                              Int(cryptOff) + Int(cryptSize) <= slice.size,
                              slice.base + Int(cryptOff) >= slice.base + headerSize + Int(commandBytes) else {
                            throw HelperDecryptError.malformedMachO("invalid encrypted range in \(url.lastPathComponent)")
                        }
                        result.append(HelperEncryptedSlice(
                            cpu: cpu,
                            subtype: subtype,
                            sliceOffset: slice.base,
                            cryptOffsetInSlice: Int(cryptOff),
                            cryptSize: Int(cryptSize),
                            cryptIDFileOffset: cursor + 16
                        ))
                    }
                }
                cursor += Int(size)
            }
            if sawEncryption && cursor != end {
                throw HelperDecryptError.malformedMachO("load command length mismatch")
            }
        }
        return result
    }

    static func u32(_ data: Data, _ offset: Int, _ big: Bool) -> UInt32? {
        guard offset >= 0, offset + 4 <= data.count else { return nil }
        let bytes = data.withUnsafeBytes { Array($0[offset..<(offset + 4)]) }
        var value: UInt32 = 0
        for byte in (big ? bytes : bytes.reversed()) {
            value = (value << 8) | UInt32(byte)
        }
        return value
    }

    static func u64(_ data: Data, _ offset: Int, _ big: Bool) -> UInt64 {
        var value: UInt64 = 0
        let bytes = data.withUnsafeBytes { Array($0[offset..<(offset + 8)]) }
        for byte in (big ? bytes : bytes.reversed()) {
            value = (value << 8) | UInt64(byte)
        }
        return value
    }
}

enum HelperDecryptEngine {
    static let bundleSuffix = ".fpbundle"

    static func writeDecrypt(request: SDHelperRequest) throws -> SDHelperManifest {
        guard let payloadName = request.payloadName, isValidComponent(payloadName) else {
            throw HelperDecryptError.missingRequestField("payloadName")
        }
        let outputName = request.outputName ?? SDHelperProtocol.defaultDecryptedIPAName
        guard outputName == outputName.replacingOccurrences(of: "/", with: ""),
              !outputName.isEmpty, !outputName.contains("..") else {
            throw HelperDecryptError.missingRequestField("outputName")
        }
        let started = Date()
        let info = Bundle.main.infoDictionary ?? [:]
        let bundleID = info["CFBundleIdentifier"] as? String ?? "unknown"
        let version = info["CFBundleShortVersionString"] as? String ?? "0"
        let build = info["CFBundleVersion"] as? String ?? "0"
        let fileManager = FileManager.default
        guard let documents = fileManager.urls(for: .documentDirectory, in: .userDomainMask).first else {
            throw HelperWriteError.resultDirectory
        }
        let bundleURL = Bundle.main.bundleURL
        let source = bundleURL.appendingPathComponent("EmbeddedPayload/\(payloadName)", isDirectory: true)
        guard fileManager.fileExists(atPath: source.path) else {
            throw HelperDecryptError.missingEmbeddedPayload(payloadName)
        }

        let resultDirectory = documents.appendingPathComponent(SDHelperProtocol.resultDirectoryName, isDirectory: true)
        let workDirectory = documents.appendingPathComponent("Work-\(request.jobID)", isDirectory: true)
        try? fileManager.removeItem(at: resultDirectory)
        try? fileManager.removeItem(at: workDirectory)
        try fileManager.createDirectory(at: resultDirectory, withIntermediateDirectories: true)
        try fileManager.createDirectory(at: workDirectory, withIntermediateDirectories: true)
        defer { try? fileManager.removeItem(at: workDirectory) }

        let payloadRoot = workDirectory.appendingPathComponent("Payload", isDirectory: true)
        let outputApp = payloadRoot.appendingPathComponent("\(payloadName).app", isDirectory: true)
        try fileManager.createDirectory(at: outputApp, withIntermediateDirectories: true)

        var reports: [HelperFileReport] = []
        try copyAndDecrypt(source: source, destination: outputApp, relativePath: "", reports: &reports)
        let encryptedCount = reports.reduce(0) { $0 + $1.slices.count }
        guard encryptedCount > 0 else { throw HelperDecryptError.noEncryptedSlices }

        let reportURL = resultDirectory.appendingPathComponent(SDHelperProtocol.decryptionReportName)
        let report = HelperDecryptionReport(
            protocolVersion: request.protocolVersion,
            jobID: request.jobID,
            payloadName: payloadName,
            inputSHA256: request.inputSHA256 ?? "",
            outputName: outputName,
            completedAt: Date(),
            encryptedSliceCount: encryptedCount,
            files: reports,
            metadata: ["helperBundleID": bundleID, "method": "mremap_encrypted"]
        )
        let reportData = try SDHelperProtocol.encoder().encode(report)
        try reportData.write(to: reportURL, options: [.atomic, .completeFileProtection])

        let outputURL = resultDirectory.appendingPathComponent(outputName)
        if fileManager.fileExists(atPath: outputURL.path) { try fileManager.removeItem(at: outputURL) }
        do {
            try fileManager.zipItem(
                at: workDirectory,
                to: outputURL,
                shouldKeepParent: false,
                compressionMethod: .deflate
            )
        } catch {
            throw HelperDecryptError.outputPackage(error.localizedDescription)
        }
        let outputSize = Int64((try outputURL.resourceValues(forKeys: [.fileSizeKey])).fileSize ?? 0)
        guard outputSize > 0 else { throw HelperDecryptError.outputPackage("archive is empty") }
        let outputSHA = try sha256Hex(fileAt: outputURL)
        let reportSize = Int64(reportData.count)
        let reportSHA = sha256Hex(reportData)

        let manifest = SDHelperManifest(
            protocolVersion: SDHelperProtocol.version,
            jobID: request.jobID,
            nonce: request.nonce,
            helperBundleID: bundleID,
            helperVersion: version,
            helperBuild: build,
            status: SDHelperManifest.successStatus,
            startedAt: started,
            completedAt: Date(),
            files: [
                SDHelperFile(path: outputName, size: outputSize, sha256: outputSHA),
                SDHelperFile(path: SDHelperProtocol.decryptionReportName, size: reportSize, sha256: reportSHA),
            ],
            metadata: [
                "mode": request.mode,
                "payloadName": payloadName,
                "encryptedSlices": String(encryptedCount),
                "outputName": outputName,
                "inputSHA256": request.inputSHA256 ?? "",
            ],
            failure: nil
        )
        let manifestData = try SDHelperProtocol.encoder().encode(manifest)
        try manifestData.write(
            to: resultDirectory.appendingPathComponent(SDHelperProtocol.manifestName),
            options: [.atomic, .completeFileProtection]
        )
        return manifest
    }

    private static func copyAndDecrypt(
        source: URL,
        destination: URL,
        relativePath: String,
        reports: inout [HelperFileReport]
    ) throws {
        let fileManager = FileManager.default
        let children = try fileManager.contentsOfDirectory(
            at: source,
            includingPropertiesForKeys: [.isDirectoryKey, .isSymbolicLinkKey],
            options: []
        ).sorted { $0.lastPathComponent < $1.lastPathComponent }

        for child in children {
            let values = try child.resourceValues(forKeys: [.isDirectoryKey, .isSymbolicLinkKey])
            let decodedName = decodeBundleComponent(child.lastPathComponent)
            let out = destination.appendingPathComponent(decodedName)
            let relative = relativePath.isEmpty ? decodedName : relativePath + "/" + decodedName
            if values.isSymbolicLink == true {
                let target = try fileManager.destinationOfSymbolicLink(atPath: child.path)
                let decodedTarget = target.split(separator: "/", omittingEmptySubsequences: false)
                    .map { decodeBundleComponent(String($0)) }.joined(separator: "/")
                try fileManager.createSymbolicLink(atPath: out.path, withDestinationPath: decodedTarget)
            } else if values.isDirectory == true {
                // The app sandbox can deny the helper process access to
                // SC_Info inside its own installed bundle, even though
                // fairplayd reads those files successfully. The parent
                // restores original SC_Info members when publishing the IPA.
                if child.lastPathComponent == "SC_Info" { continue }
                try fileManager.createDirectory(at: out, withIntermediateDirectories: true)
                try copyAndDecrypt(source: child, destination: out, relativePath: relative, reports: &reports)
            } else {
                try fileManager.copyItem(at: child, to: out)
                if HelperMachO.hasMachOMagic(child) {
                    let slices = try HelperMachO.encryptedSlices(at: child)
                    if !slices.isEmpty {
                        let sliceReports = try decrypt(source: child, destination: out, slices: slices)
                        reports.append(HelperFileReport(path: relative, slices: sliceReports))
                    }
                }
            }
        }
    }

    private static func decrypt(source: URL, destination: URL, slices: [HelperEncryptedSlice]) throws -> [HelperSliceReport] {
        let output = try FileHandle(forUpdating: destination)
        defer { try? output.close() }
        let fd = open(source.path, O_RDONLY)
        guard fd >= 0 else { throw HelperDecryptError.mapFailed(source.lastPathComponent, errno) }
        defer { close(fd) }

        var reports: [HelperSliceReport] = []
        for slice in slices {
            try output.seek(toOffset: UInt64(slice.cryptOffsetInFile))
            guard let encrypted = try output.read(upToCount: slice.cryptSize), encrypted.count == slice.cryptSize else {
                throw HelperDecryptError.malformedMachO("cannot read encrypted range of \(source.lastPathComponent)")
            }
            let mappingLength = ((slice.cryptOffsetInSlice + slice.cryptSize + HelperMachO.pageSize - 1)
                / HelperMachO.pageSize) * HelperMachO.pageSize
            guard let mapping = mmap(
                nil, mappingLength, PROT_READ, MAP_PRIVATE, fd, off_t(slice.sliceOffset)
            ), mapping != UnsafeMutableRawPointer(bitPattern: -1) else {
                throw HelperDecryptError.mapFailed(source.lastPathComponent, errno)
            }
            defer { munmap(mapping, mappingLength) }

            let encryptedAddress = mapping.advanced(by: slice.cryptOffsetInSlice)
            let rc = sd_mremap_encrypted(encryptedAddress, slice.cryptSize, 2, slice.cpu, slice.subtype)
            guard rc == 0 else {
                throw HelperDecryptError.fairPlayFailed(source.lastPathComponent, rc, errno)
            }
            // Touching every byte also faults in every page, ensuring a page
            // failure is observable before success is reported.
            let decrypted = Data(bytes: UnsafeRawPointer(encryptedAddress), count: slice.cryptSize)
            var changed = 0
            for index in 0..<slice.cryptSize where encrypted[index] != decrypted[index] { changed += 1 }
            guard changed > 0 else { throw HelperDecryptError.unchangedSlice(source.lastPathComponent) }
            let before = entropy(encrypted)
            let after = entropy(decrypted)
            guard after < before else {
                throw HelperDecryptError.unchangedSlice("\(source.lastPathComponent) entropy did not fall")
            }
            try output.seek(toOffset: UInt64(slice.cryptOffsetInFile))
            try output.write(contentsOf: decrypted)
            try output.seek(toOffset: UInt64(slice.cryptIDFileOffset))
            try output.write(contentsOf: Data(repeating: 0, count: 4))
            reports.append(HelperSliceReport(
                cpuType: slice.cpu,
                cpuSubtype: slice.subtype,
                cryptOffset: slice.cryptOffsetInFile,
                cryptSize: slice.cryptSize,
                changedBytes: changed,
                entropyBefore: before,
                entropyAfter: after
            ))
        }
        try output.synchronize()
        return reports
    }

    private static func decodeBundleComponent(_ name: String) -> String {
        guard name.hasSuffix(bundleSuffix) else { return name }
        return String(name.dropLast(bundleSuffix.count))
    }

    private static func isValidComponent(_ name: String) -> Bool {
        !name.isEmpty && name != "." && name != ".." && !name.contains("/") && !name.contains("\\")
    }

    private static func entropy(_ data: Data) -> Double {
        guard !data.isEmpty else { return 0 }
        var counts = [Int](repeating: 0, count: 256)
        data.withUnsafeBytes { raw in
            for byte in raw { counts[Int(byte)] += 1 }
        }
        let total = Double(data.count)
        var result = 0.0
        for count in counts where count > 0 {
            let probability = Double(count) / total
            result -= probability * log2(probability)
        }
        return result
    }

    static func sha256Hex(_ data: Data) -> String {
        SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined()
    }

    static func sha256Hex(fileAt url: URL) throws -> String {
        let handle = try FileHandle(forReadingFrom: url)
        defer { try? handle.close() }
        var hasher = SHA256()
        while let chunk = try handle.read(upToCount: 1_048_576), !chunk.isEmpty {
            hasher.update(data: chunk)
        }
        return hasher.finalize().map { String(format: "%02x", $0) }.joined()
    }
}
