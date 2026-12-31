import Foundation
import ZIPFoundation

@main
struct StockDeviceCoreTests {
    static var failures = 0

    static func check(_ condition: @autoclosure () -> Bool, _ message: String, file: StaticString = #file, line: UInt = #line) {
        guard condition() else {
            failures += 1
            print("FAIL \(file):\(line): \(message)")
            return
        }
    }

    static func expectError<T>(_ message: String, contains expected: String, _ body: () throws -> T) {
        do {
            _ = try body()
            check(false, "\(message): expected error containing \(expected)")
        } catch {
            check(error.localizedDescription.contains(expected), "\(message): got \(error.localizedDescription), wanted \(expected)")
        }
    }

    static func main() throws {
        pairingParserTests()
        pairingStoreTests()
        profileAndSigningStoreTests()
        helperProtocolTests()
        manifestValidatorTests()
        resultReaderTests()
        machOSignatureTests()
        helperPackageTests()
        publisherTests()
        if failures > 0 {
            print("FAILED: \(failures) StockDevice core checks")
            exit(1)
        }
        print("PASS: StockDevice core parser, storage, signing, manifest, retrieval, timeout, integrity, packaging and metadata-merge checks")
    }

    // MARK: Fixtures

    static func plist(_ dictionary: [String: Any]) throws -> Data {
        try PropertyListSerialization.data(fromPropertyList: dictionary, format: .xml, options: 0)
    }

    static func pairingDictionary(remote: Bool, lockdown: Bool) -> [String: Any] {
        var dictionary: [String: Any] = [:]
        if remote {
            dictionary["public_key"] = Data(repeating: 1, count: 32)
            dictionary["private_key"] = Data(repeating: 2, count: 32)
            dictionary["identifier"] = "11111111-2222-3333-4444-555555555555"
            dictionary["alt_irk"] = Data(repeating: 3, count: 16)
        }
        if lockdown {
            dictionary["HostID"] = "host-id"
            dictionary["SystemBUID"] = "system-buid"
            for key in ["DeviceCertificate", "HostCertificate", "HostPrivateKey", "RootCertificate", "RootPrivateKey"] {
                dictionary[key] = Data([1, 2, 3, 4])
            }
            dictionary["EscrowBag"] = Data([5, 6])
            dictionary["UDID"] = "00008110-001234567890001E"
        }
        return dictionary
    }

    static func pairingTests() throws -> Data { try plist(pairingDictionary(remote: true, lockdown: true)) }

    static func profileData(
        applicationIdentifier: String,
        team: String = "TEAMID",
        expired: Bool = false,
        getTaskAllow: Bool = true
    ) throws -> Data {
        let plistData = try plist([
            "UUID": "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
            "Name": "IPA Helper Development",
            "TeamIdentifier": [team],
            "ExpirationDate": Date(timeIntervalSince1970: expired ? 1_000 : 4_102_444_800),
            "ProvisionedDevices": ["00008110-001234567890001E"],
            "Entitlements": [
                "application-identifier": applicationIdentifier,
                "get-task-allow": getTaskAllow,
            ],
        ])
        return Data("CMS-SIGNATURE-PREFIX".utf8) + plistData + Data("CMS-SIGNATURE-SUFFIX".utf8)
    }

    static func signingMaterial(_ profile: SDProvisioningProfile, bundleID: String) -> SDHelperSigningMaterial {
        SDHelperSigningMaterial(
            p12URL: URL(fileURLWithPath: "/tmp/fake.p12"),
            profileURL: URL(fileURLWithPath: "/tmp/fake.mobileprovision"),
            password: "not-a-real-password",
            profile: profile,
            bundleIdentifier: bundleID
        )
    }

    static func tempDirectory(_ name: String) throws -> URL {
        let directory = FileManager.default.temporaryDirectory
            .appendingPathComponent("StockDeviceTests-\(name)-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        return directory
    }

    // MARK: Tests

    static func pairingParserTests() {
        do {
            let merged = try SDPairingParser.parse(pairingTests())
            check(merged.kind == .merged, "merged kind")
            check(merged.summary.hasRemotePairingKeys && merged.summary.hasLockdownKeys, "merged fields")
            check(merged.summary.identifier == "11111111-2222-3333-4444-555555555555", "identifier")
            check(merged.summary.deviceUDID == "00008110-001234567890001E", "UDID")
            check(merged.canOpenRemotePairingSession, "merged supports session")

            let remote = try SDPairingParser.parse(plist(pairingDictionary(remote: true, lockdown: false)))
            check(remote.kind == .remotePairing && remote.canOpenRemotePairingSession, "remote only")
            check(remote.summary.deviceUDID == nil, "remote only has no lockdown UDID")

            let lockdown = try SDPairingParser.parse(plist(pairingDictionary(remote: false, lockdown: true)))
            check(lockdown.kind == .lockdown && !lockdown.canOpenRemotePairingSession, "lockdown only")

            var bad = pairingDictionary(remote: true, lockdown: false)
            bad["public_key"] = Data([1, 2])
            expectError("short public key", contains: "public_key") { try SDPairingParser.parse(plist(bad)) }
            bad = pairingDictionary(remote: true, lockdown: false)
            bad["alt_irk"] = Data(count: 15)
            expectError("short alt irk", contains: "alt_irk") { try SDPairingParser.parse(plist(bad)) }
            expectError("empty", contains: "empty") { try SDPairingParser.parse(Data()) }
            expectError("not plist", contains: "property list") { try SDPairingParser.parse(Data("nope".utf8)) }
            expectError("empty dictionary", contains: "neither") { try SDPairingParser.parse(plist([:])) }
            expectError("oversize", contains: "1 MiB") {
                try SDPairingParser.parse(Data(count: SDPairingParser.maximumBytes + 1))
            }
            let summaryDescription = String(describing: merged.summary)
            check(!summaryDescription.contains("11111111-2222-3333-4444-555555555555"), "summary must not dump host identifier")
        } catch {
            check(false, "pairing parser threw \(error)")
        }
    }

    static func pairingStoreTests() {
        let storage = SDMemoryPairingStorage()
        let store = SDPairingRecordStore(storage: storage)
        do {
            let record = try store.importData(try pairingTests())
            check(store.current == record, "import stores current")
            check(storage.data == record.data, "storage persists bytes")
            let reloaded = SDPairingRecordStore(storage: storage)
            check(reloaded.current?.summary == record.summary, "reload parses persisted bytes")
            let remote = try plist(pairingDictionary(remote: true, lockdown: false))
            let replacement = try store.importData(remote)
            check(store.current?.kind == .remotePairing && replacement.data == remote, "replacement")
            try store.remove()
            check(store.current == nil && storage.data == nil, "remove")
        } catch {
            check(false, "pairing store threw \(error)")
        }
    }

    static func profileAndSigningStoreTests() {
        do {
            let explicit = try SDProvisioningProfile.parse(profileData(applicationIdentifier: "TEAMID.local.ipalab.stockhelper"))
            check(explicit.teamIdentifier == "TEAMID", "team")
            check(explicit.getTaskAllow, "development entitlement")
            check(explicit.provisionedDeviceCount == 1, "devices")
            check(explicit.allows(bundleIdentifier: "local.ipalab.stockhelper"), "explicit allows")
            check(!explicit.allows(bundleIdentifier: "local.ipalab.other"), "explicit rejects other")
            let explicitResolved = try explicit.resolvedBundleIdentifier(preference: "ignored.preference")
            check(explicitResolved == "local.ipalab.stockhelper", "explicit resolves fixed ID")
            try explicit.validateDevelopment(at: Date(timeIntervalSince1970: 2_000))

            let wildcard = try SDProvisioningProfile.parse(profileData(applicationIdentifier: "TEAMID.*"))
            check(wildcard.isWildcard, "wildcard")
            check(wildcard.allows(bundleIdentifier: "banana.helper.probe"), "wildcard allows suffix")
            let wildcardResolved = try wildcard.resolvedBundleIdentifier(preference: "banana.helper.probe")
            let wildcardDefault = try wildcard.resolvedBundleIdentifier(preference: nil)
            check(wildcardResolved == "banana.helper.probe", "wildcard preference")
            check(wildcardDefault == "local.ipalab.stockhelper", "wildcard default")
            expectError("wildcard invalid identifier", contains: "does not permit") {
                try wildcard.resolvedBundleIdentifier(preference: "bad")
            }

            let expired = try SDProvisioningProfile.parse(profileData(applicationIdentifier: "TEAMID.*", expired: true))
            expectError("expired", contains: "expired") { try expired.validateDevelopment(at: Date(timeIntervalSince1970: 2_000)) }
            let nonDev = try SDProvisioningProfile.parse(profileData(applicationIdentifier: "TEAMID.*", getTaskAllow: false))
            expectError("not development", contains: "get-task-allow") { try nonDev.validateDevelopment() }
            expectError("no plist", contains: "no plist") { try SDProvisioningProfile.parse(Data("nothing".utf8)) }

            let directory = try tempDirectory("signing")
            defer { try? FileManager.default.removeItem(at: directory) }
            let secrets = SDMemorySigningSecretStorage()
            let store = SDSigningStore(directory: directory, secrets: secrets)
            let data = try profileData(applicationIdentifier: "TEAMID.*")
            let material = try store.save(
                p12Data: Data([9, 8, 7]),
                password: "secret",
                profileData: data,
                bundleIDPreference: "banana.helper.probe",
                at: Date(timeIntervalSince1970: 2_000)
            )
            check(material.bundleIdentifier == "banana.helper.probe", "stored helper ID")
            let loaded = try store.load(at: Date(timeIntervalSince1970: 2_000))
            check(loaded?.bundleIdentifier == "banana.helper.probe", "load helper ID")
            check(loaded?.password == "secret", "load password")
            check(secrets.password == "secret", "password is in secret storage, not files")
            try store.remove()
            let removedMaterial = try store.load(at: Date(timeIntervalSince1970: 2_000))
            check(removedMaterial == nil, "remove signing material")
        } catch {
            check(false, "profile/signing tests threw \(error)")
        }
    }

    static func helperProtocolTests() {
        let request = SDHelperRequest.probe()
        let info: [String: Any] = [SDHelperProtocol.requestInfoPlistKey: SDHelperProtocol.dictionary(for: request)]
        check(SDHelperProtocol.request(from: info) == request, "request round trip")
        check(SDHelperProtocol.request(from: [:]) == nil, "missing request")
        do {
            let manifest = SDHelperManifest(
                protocolVersion: SDHelperProtocol.version,
                jobID: request.jobID,
                nonce: request.nonce,
                helperBundleID: "local.ipalab.stockhelper",
                helperVersion: "1.0.0",
                helperBuild: "1",
                status: SDHelperManifest.successStatus,
                startedAt: Date(timeIntervalSince1970: 100),
                completedAt: Date(timeIntervalSince1970: 101),
                files: [SDHelperFile(path: "payload.bin", size: 1, sha256: String(repeating: "a", count: 64))],
                metadata: ["mode": "probe"],
                failure: nil
            )
            let encoded = try SDHelperProtocol.encoder().encode(manifest)
            let decoded = try SDHelperProtocol.decoder().decode(SDHelperManifest.self, from: encoded)
            check(decoded == manifest, "manifest round trip")
        } catch { check(false, "helper protocol threw \(error)") }
    }

    static func validManifest(request: SDHelperRequest, payload: Data, bundle: String = "local.ipalab.stockhelper") -> SDHelperManifest {
        SDHelperManifest(
            protocolVersion: SDHelperProtocol.version,
            jobID: request.jobID,
            nonce: request.nonce,
            helperBundleID: bundle,
            helperVersion: "1.0.0",
            helperBuild: "1",
            status: SDHelperManifest.successStatus,
            startedAt: Date(timeIntervalSince1970: 100),
            completedAt: Date(timeIntervalSince1970: 101),
            files: [SDHelperFile(path: SDHelperProtocol.payloadName, size: Int64(payload.count), sha256: SDHashing.sha256Hex(payload))],
            metadata: ["mode": "probe"],
            failure: nil
        )
    }

    static func manifestValidatorTests() {
        let request = SDHelperRequest.probe()
        let payload = Data("payload".utf8)
        let manifest = validManifest(request: request, payload: payload)
        do {
            try SDHelperManifestValidator.validate(manifest, request: request, helperBundleID: "local.ipalab.stockhelper")
        } catch { check(false, "valid manifest rejected: \(error)") }

        let wrongBundle = validManifest(request: request, payload: payload, bundle: "other.bundle")
        expectError("wrong bundle", contains: "another helper bundle") {
            try SDHelperManifestValidator.validate(wrongBundle, request: request, helperBundleID: "local.ipalab.stockhelper")
        }
        let wrongNonce = SDHelperManifest(
            protocolVersion: SDHelperProtocol.version, jobID: request.jobID, nonce: "wrong", helperBundleID: "local.ipalab.stockhelper",
            helperVersion: "1", helperBuild: "1", status: "ok", startedAt: Date(), completedAt: Date(),
            files: manifest.files, metadata: nil, failure: nil
        )
        expectError("wrong nonce", contains: "another job") {
            try SDHelperManifestValidator.validate(wrongNonce, request: request, helperBundleID: "local.ipalab.stockhelper")
        }
        let unsafe = SDHelperManifest(
            protocolVersion: SDHelperProtocol.version, jobID: request.jobID, nonce: request.nonce, helperBundleID: "local.ipalab.stockhelper",
            helperVersion: "1", helperBuild: "1", status: "ok", startedAt: Date(), completedAt: Date(),
            files: [SDHelperFile(path: "../payload.bin", size: 1, sha256: String(repeating: "a", count: 64))],
            metadata: nil, failure: nil
        )
        expectError("unsafe file name", contains: "unsafe") {
            try SDHelperManifestValidator.validate(unsafe, request: request, helperBundleID: "local.ipalab.stockhelper")
        }
        let failed = SDHelperManifest(
            protocolVersion: SDHelperProtocol.version, jobID: request.jobID, nonce: request.nonce, helperBundleID: "local.ipalab.stockhelper",
            helperVersion: "1", helperBuild: "1", status: "failed", startedAt: Date(), completedAt: Date(),
            files: manifest.files, metadata: nil, failure: "helper boom"
        )
        expectError("reported failure", contains: "helper boom") {
            try SDHelperManifestValidator.validate(failed, request: request, helperBundleID: "local.ipalab.stockhelper")
        }
    }

    final class FakeResultSession: SDHelperResultSession {
        var manifest: Data
        var files: [String: Data]
        var readFailures = 0
        var downloadFailures = 0
        var invalidSession = false
        init(manifest: Data, files: [String: Data]) {
            self.manifest = manifest
            self.files = files
        }
        func readDocument(bundleID: String, path: String, maxBytes: Int) throws -> SDDocumentPayload {
            if invalidSession { throw SDBackendError(code: "session_invalid", message: "lost") }
            if readFailures > 0 {
                readFailures -= 1
                throw SDBackendError(code: "document_read_failed", message: "missing document")
            }
            guard path == "Result/result.json" else {
                throw SDBackendError(code: "document_read_failed", message: "wrong manifest path")
            }
            return SDDocumentPayload(path: path, size: manifest.count, sha256: SDHashing.sha256Hex(manifest), dataBase64: manifest.base64EncodedString())
        }
        func downloadDocument(bundleID: String, path: String, to localURL: URL, maxBytes: UInt64) throws -> SDDownloadedDocument {
            if invalidSession { throw SDBackendError(code: "session_invalid", message: "lost") }
            if downloadFailures > 0 {
                downloadFailures -= 1
                throw SDBackendError(code: "document_download_failed", message: "interrupted")
            }
            let name = path.replacingOccurrences(of: "Result/", with: "")
            guard let data = files[name] else {
                throw SDBackendError(code: "document_read_failed", message: "missing file")
            }
            try data.write(to: localURL, options: .atomic)
            return SDDownloadedDocument(path: path, localPath: localURL.path, size: UInt64(data.count), sha256: SDHashing.sha256Hex(data))
        }
    }

    static func resultReaderTests() {
        let request = SDHelperRequest.probe()
        let payload = Data("verified payload".utf8)
        let manifest = validManifest(request: request, payload: payload)
        do {
            let encoded = try SDHelperProtocol.encoder().encode(manifest)
            let session = FakeResultSession(manifest: encoded, files: ["payload.bin": payload])
            let root = try tempDirectory("reader")
            defer { try? FileManager.default.removeItem(at: root) }
            let destination = root.appendingPathComponent("published", isDirectory: true)
            let reader = SDHelperResultReader(timeout: 1, pollInterval: 0, now: { Date() }, sleep: { _ in })
            let retrieved = try reader.retrieve(
                session: session, helperBundleID: "local.ipalab.stockhelper",
                request: request, destinationDirectory: destination
            )
            check(retrieved.manifest == manifest, "reader returns manifest")
            check(retrieved.files.count == 1, "reader returns one file")
            let publishedBytes = try Data(contentsOf: destination.appendingPathComponent("payload.bin"))
            check(publishedBytes == payload, "published bytes")
            check(retrieved.files[0].sha256 == SDHashing.sha256Hex(payload), "published digest")
            check(!FileManager.default.fileExists(atPath: root.appendingPathComponent(".result-partial").path), "no partial")

            // Missing manifest is retried until the deadline.
            let missing = FakeResultSession(manifest: encoded, files: [:])
            missing.readFailures = 20
            expectError("timeout", contains: "Could not retrieve") {
                try reader.retrieve(
                    session: missing, helperBundleID: "local.ipalab.stockhelper",
                    request: request, destinationDirectory: root.appendingPathComponent("missing")
                )
            }

            // Transient document transfer is retried once.
            let interrupted = FakeResultSession(manifest: encoded, files: ["payload.bin": payload])
            interrupted.downloadFailures = 1
            let dest2 = root.appendingPathComponent("retry")
            let retried = try reader.retrieve(
                session: interrupted, helperBundleID: "local.ipalab.stockhelper",
                request: request, destinationDirectory: dest2
            )
            check(retried.files.count == 1, "interrupted transfer retried")

            // Wrong bytes fail integrity and do not publish the staging folder.
            let corrupt = FakeResultSession(manifest: encoded, files: ["payload.bin": Data("corrupt".utf8)])
            let dest3 = root.appendingPathComponent("corrupt")
            expectError("corruption", contains: "SHA-256") {
                try reader.retrieve(
                    session: corrupt, helperBundleID: "local.ipalab.stockhelper",
                    request: request, destinationDirectory: dest3
                )
            }
            check(!FileManager.default.fileExists(atPath: dest3.path), "corrupt result not published")

            let lost = FakeResultSession(manifest: encoded, files: ["payload.bin": payload])
            lost.invalidSession = true
            expectError("invalid session", contains: "session_invalid") {
                try reader.retrieve(
                    session: lost, helperBundleID: "local.ipalab.stockhelper",
                    request: request, destinationDirectory: root.appendingPathComponent("lost")
                )
            }
        } catch {
            check(false, "result reader tests threw \(error)")
        }
    }

    static func machO(_ signed: Bool) -> Data {
        var data = Data()
        func append(_ value: UInt32) {
            var little = value.littleEndian
            withUnsafeBytes(of: &little) { data.append(contentsOf: $0) }
        }
        append(0xfeedfacf)
        append(0x0100000c)
        append(0)
        append(2)
        append(signed ? 1 : 0)
        append(signed ? 16 : 0)
        append(0)
        append(0)
        if signed {
            append(0x1d)
            append(16)
            append(0)
            append(0)
        }
        return data
    }

    static func machOSignatureTests() {
        do {
            let root = try tempDirectory("macho")
            defer { try? FileManager.default.removeItem(at: root) }
            let signedURL = root.appendingPathComponent("signed")
            let unsignedURL = root.appendingPathComponent("unsigned")
            try machO(true).write(to: signedURL)
            try machO(false).write(to: unsignedURL)
            check(SDHelperSignatureVerifier.machOHasCodeSignature(at: signedURL), "thin signed Mach-O")
            check(!SDHelperSignatureVerifier.machOHasCodeSignature(at: unsignedURL), "thin unsigned Mach-O")
            // Universal binary with two arm64 slices.
            let slice = machO(true)
            var fat = Data()
            func be(_ value: UInt32) {
                var big = value.bigEndian
                withUnsafeBytes(of: &big) { fat.append(contentsOf: $0) }
            }
            be(0xcafebabe); be(2)
            for index in 0..<2 {
                be(0x0100000c); be(0); be(UInt32(48 + index * 128)); be(UInt32(slice.count)); be(0)
            }
            while fat.count < 48 { fat.append(0) }
            fat.append(slice); while fat.count < 176 { fat.append(0) }
            fat.append(slice)
            let fatURL = root.appendingPathComponent("fat")
            try fat.write(to: fatURL)
            check(SDHelperSignatureVerifier.machOHasCodeSignature(at: fatURL), "fat signed Mach-O")
        } catch { check(false, "Mach-O test threw \(error)") }
    }

    struct NoopSigner: SDHelperSigner {
        func sign(folder: URL, material: SDHelperSigningMaterial) throws {}
    }

    static func helperPackageTests() {
        do {
            let root = try tempDirectory("package")
            defer { try? FileManager.default.removeItem(at: root) }
            let templateRoot = root.appendingPathComponent("template", isDirectory: true)
            let app = templateRoot.appendingPathComponent("Payload/StockDeviceHelper.app", isDirectory: true)
            try FileManager.default.createDirectory(at: app.appendingPathComponent("_CodeSignature"), withIntermediateDirectories: true)
            let info: [String: Any] = [
                "CFBundleIdentifier": "local.ipalab.stockhelper",
                "CFBundleExecutable": "StockDeviceHelper",
                "CFBundleShortVersionString": "1.0.0",
                "CFBundleVersion": "1",
            ]
            try plist(info).write(to: app.appendingPathComponent("Info.plist"))
            try machO(true).write(to: app.appendingPathComponent("StockDeviceHelper"))
            try Data("<plist/>".utf8).write(to: app.appendingPathComponent("_CodeSignature/CodeResources"))
            let template = root.appendingPathComponent("StockDeviceHelper.ipa")
            try FileManager.default.zipItem(at: templateRoot, to: template, shouldKeepParent: false)
            let profile = try SDProvisioningProfile.parse(profileData(applicationIdentifier: "TEAMID.local.ipalab.stockhelper"))
            let material = signingMaterial(profile, bundleID: "local.ipalab.stockhelper")
            let builder = SDHelperPackageBuilder(templateURL: template, signer: NoopSigner())
            let request = SDHelperRequest.probe()
            let output = root.appendingPathComponent("signed.ipa")
            let prepared = try builder.prepare(
                signing: material, request: request, outputURL: output,
                now: Date(timeIntervalSince1970: 2_000)
            )
            check(prepared.bundleIdentifier == "local.ipalab.stockhelper", "builder bundle ID")
            let outputDigest = try SDHashing.sha256Hex(fileAt: output)
            check(prepared.size > 0 && prepared.sha256 == outputDigest, "builder digest")
            let unpacked = root.appendingPathComponent("verify", isDirectory: true)
            try FileManager.default.unzipItem(at: output, to: unpacked)
            let signedApp = unpacked.appendingPathComponent("Payload/StockDeviceHelper.app")
            let signedInfo = try PropertyListSerialization.propertyList(
                from: Data(contentsOf: signedApp.appendingPathComponent("Info.plist")), options: [], format: nil
            ) as! [String: Any]
            check(SDHelperProtocol.request(from: signedInfo) == request, "builder embeds request")
            let appliedProfile = try Data(contentsOf: signedApp.appendingPathComponent("embedded.mobileprovision"))
            let codeResources = try Data(contentsOf: signedApp.appendingPathComponent("_CodeSignature/CodeResources"))
            check(appliedProfile == profile.rawData, "builder applies profile")
            check(codeResources == Data("<plist/>".utf8), "builder retains CodeResources")

            // Decrypt packaging: embed a target app, replicate SINF paths and
            // make nested bundle directory names opaque to the helper signer.
            let targetRoot = root.appendingPathComponent("target", isDirectory: true)
            let targetApp = targetRoot.appendingPathComponent("Payload/Test.app", isDirectory: true)
            try FileManager.default.createDirectory(at: targetApp.appendingPathComponent("SC_Info"), withIntermediateDirectories: true)
            try FileManager.default.createDirectory(at: targetApp.appendingPathComponent("Frameworks/Lib.framework"), withIntermediateDirectories: true)
            try FileManager.default.createDirectory(at: targetApp.appendingPathComponent("Watch"), withIntermediateDirectories: true)
            try plist(["CFBundleExecutable": "Test", "CFBundleIdentifier": "test.embedded"]).write(to: targetApp.appendingPathComponent("Info.plist"))
            let targetExecutable = machO(true)
            try targetExecutable.write(to: targetApp.appendingPathComponent("Test"))
            try Data("sinf".utf8).write(to: targetApp.appendingPathComponent("SC_Info/Test.sinf"))
            try Data("supf".utf8).write(to: targetApp.appendingPathComponent("SC_Info/Test.supf"))
            try plist([
                "SinfPaths": ["SC_Info/Test.sinf"],
                "SinfReplicationPaths": ["Frameworks/Lib.framework/SC_Info/Lib.sinf", "Watch/SC_Info/Test.sinf"],
            ]).write(to: targetApp.appendingPathComponent("SC_Info/Manifest.plist"))
            try machO(true).write(to: targetApp.appendingPathComponent("Frameworks/Lib.framework/Lib"))
            try Data("dylib-bytes".utf8).write(to: targetApp.appendingPathComponent("Frameworks/libswiftExample.dylib"))
            try Data("watch".utf8).write(to: targetApp.appendingPathComponent("Watch/Test.watchkitapp"))
            let targetIPA = root.appendingPathComponent("Target.ipa")
            try FileManager.default.zipItem(at: targetRoot, to: targetIPA, shouldKeepParent: false)
            let targetName = try SDHelperPackageBuilder.targetAppName(inIPA: targetIPA)
            check(targetName == "Test", "target app discovery")
            let decryptRequest = SDHelperRequest.decrypt(payloadName: "Test", inputSHA256: String(repeating: "b", count: 64))
            let decryptOutput = root.appendingPathComponent("decrypt-helper.ipa")
            let decryptPrepared = try builder.prepare(
                signing: material, request: decryptRequest, outputURL: decryptOutput,
                targetIPA: targetIPA, now: Date(timeIntervalSince1970: 2_000)
            )
            check(decryptPrepared.embeddedPayloadSHA256 != nil, "embedded target content digest")
            let decryptUnpacked = root.appendingPathComponent("verify-decrypt", isDirectory: true)
            try FileManager.default.unzipItem(at: decryptOutput, to: decryptUnpacked)
            let helperWithPayload = decryptUnpacked.appendingPathComponent("Payload/StockDeviceHelper.app")
            let embedded = helperWithPayload.appendingPathComponent("EmbeddedPayload/Test")
            check(FileManager.default.fileExists(atPath: embedded.appendingPathComponent("Frameworks/Lib.framework.fpbundle/Lib").path), "nested framework encoded")
            check(FileManager.default.fileExists(atPath: embedded.appendingPathComponent("Frameworks/Lib.framework.fpbundle/SC_Info/Lib.sinf").path), "nested SINF replicated")
            check(FileManager.default.fileExists(atPath: embedded.appendingPathComponent("Frameworks/libswiftExample.dylib.fpbundle").path), "dylib encoded for signer")
            check(!FileManager.default.fileExists(atPath: embedded.appendingPathComponent("Watch").path), "watch payload removed")
            let embeddedExecutable = try Data(contentsOf: embedded.appendingPathComponent("Test"))
            check(embeddedExecutable == targetExecutable, "embedded executable remains byte-identical")
            let decryptInfo = try PropertyListSerialization.propertyList(
                from: Data(contentsOf: helperWithPayload.appendingPathComponent("Info.plist")), options: [], format: nil
            ) as! [String: Any]
            check(SDHelperProtocol.request(from: decryptInfo) == decryptRequest, "decrypt request embedded")
        } catch {
            check(false, "helper package test threw \(error)")
        }
    }
    static func publisherTests() {
        do {
            let root = try tempDirectory("publisher")
            defer { try? FileManager.default.removeItem(at: root) }
            func makeIPA(_ name: String, appData: Data, metadata: Data, sinf: Data = Data("sinf".utf8)) throws -> URL {
                let source = root.appendingPathComponent(name + "-source", isDirectory: true)
                let app = source.appendingPathComponent("Payload/Test.app", isDirectory: true)
                try FileManager.default.createDirectory(at: app.appendingPathComponent("SC_Info"), withIntermediateDirectories: true)
                try Data("info".utf8).write(to: app.appendingPathComponent("Info.plist"))
                try appData.write(to: app.appendingPathComponent("Test"))
                try sinf.write(to: app.appendingPathComponent("SC_Info/Test.sinf"))
                try metadata.write(to: source.appendingPathComponent("iTunesMetadata.plist"))
                let ipa = root.appendingPathComponent(name + ".ipa")
                try FileManager.default.zipItem(at: source, to: ipa, shouldKeepParent: false)
                return ipa
            }
            let original = try makeIPA("original", appData: Data("encrypted-app".utf8), metadata: Data("original metadata".utf8))
            let helper = try makeIPA("helper", appData: Data("decrypted-app".utf8), metadata: Data("helper metadata".utf8), sinf: Data("helper sinf".utf8))
            let destination = root.appendingPathComponent("final.ipa")
            let published = try SDDecryptedIPAPublisher.publish(
                helperIPA: helper, originalIPA: original, appName: "Test", destination: destination
            )
            let expectedDigest = try SDHashing.sha256Hex(fileAt: destination)
            check(published.sha256 == expectedDigest && published.size > 0, "published digest")
            let output = try Archive(url: destination, accessMode: .read, pathEncoding: nil)
            func read(_ path: String) -> Data {
                guard let entry = output[path] else { return Data() }
                var data = Data()
                _ = try? output.extract(entry) { data.append($0) }
                return data
            }
            check(read("Payload/Test.app/Test") == Data("decrypted-app".utf8), "published decrypted app")
            check(read("iTunesMetadata.plist") == Data("original metadata".utf8), "original top-level metadata retained")
            check(read("Payload/Test.app/SC_Info/Test.sinf") == Data("sinf".utf8), "original license member retained")
        } catch {
            check(false, "publisher test threw \(error)")
        }
    }

}
