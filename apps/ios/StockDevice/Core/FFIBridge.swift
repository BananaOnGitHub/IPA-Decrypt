import Foundation

private struct SDBackendResponse<Value: Decodable>: Decodable {
    let ok: Bool
    let value: Value?
    let error: SDBackendError?
}

struct SDBackendVersion: Decodable, Equatable {
    let ffiVersion: String
    let ideviceVersion: String
}

struct SDValidatedPairing: Decodable, Equatable {
    let identifier: String
    let hasAltIRK: Bool
    let publicKeyBytes: Int
}

struct SDRSDService: Decodable, Equatable, Identifiable {
    let name: String
    let port: UInt16
    let entitlement: String
    let usesRemoteXPC: Bool
    let serviceVersion: Int?

    var id: String { name }
    // The Rust serializer spells this field usesRemoteXpc.
    private enum CodingKeys: String, CodingKey {
        case name, port, entitlement
        case usesRemoteXPC = "usesRemoteXpc"
        case serviceVersion
    }
}

struct SDRSDDiagnostics: Decodable, Equatable {
    let endpoint: String
    let rsdPort: UInt16
    let tunnelMtu: UInt16
    let protocolVersion: Int
    let uuid: String
    let services: [SDRSDService]
}

struct SDOpenedSession: Decodable {
    let endpoint: String
    let rsdPort: UInt16
    let tunnelMtu: UInt16
    let protocolVersion: Int
    let uuid: String
    let serviceCount: Int
}

struct SDProcessInfo: Decodable, Equatable, Identifiable {
    let pid: UInt32
    let executable: String?
    var id: UInt32 { pid }
}

struct SDProcessList: Decodable {
    let bundleId: String
    let processes: [SDProcessInfo]
}

/// Serial C-ABI client. `SDRSDSession` is not thread-safe; the coordinator
/// serializes all calls from its actor.
enum SDFFI {
    static func version() throws -> SDBackendVersion {
        try call(sd_version())
    }

    static func validatePairing(_ data: Data) throws -> SDValidatedPairing {
        let result: UnsafeMutablePointer<CChar>? = data.withUnsafeBytes { bytes in
            sd_validate_rppairing(
                bytes.bindMemory(to: UInt8.self).baseAddress,
                data.count
            )
        }
        return try decode(result)
    }

    fileprivate static func call<T: Decodable>(_ raw: UnsafeMutablePointer<CChar>?) throws -> T {
        try decode(raw)
    }

    private static func decode<T: Decodable>(_ raw: UnsafeMutablePointer<CChar>?) throws -> T {
        guard let raw else {
            throw SDBackendError(code: "ffi", message: "Backend returned no response")
        }
        defer { sd_string_free(raw) }
        let data = Data(String(cString: raw).utf8)
        let response: SDBackendResponse<T>
        do {
            response = try JSONDecoder().decode(SDBackendResponse<T>.self, from: data)
        } catch {
            throw SDBackendError(code: "encoding", message: "Backend returned an unreadable response")
        }
        if response.ok, let value = response.value {
            return value
        }
        throw response.error ?? SDBackendError(code: "unknown", message: "Backend operation failed")
    }
}

/// Owns an opaque Rust RSD session. All service operations run on that session;
/// callers recover from a lost session by closing and reopening it.
final class SDRSDSession: @unchecked Sendable {
    private var handle: OpaquePointer?
    let summary: SDOpenedSession

    static func open(
        pairingData: Data,
        hostname: String,
        ipv4: String,
        port: UInt16
    ) throws -> SDRSDSession {
        var handle: OpaquePointer?
        let raw: UnsafeMutablePointer<CChar>? = pairingData.withUnsafeBytes { bytes in
            hostname.withCString { host in
                ipv4.withCString { address in
                    sd_session_open(
                        bytes.bindMemory(to: UInt8.self).baseAddress,
                        pairingData.count,
                        host,
                        address,
                        port,
                        &handle
                    )
                }
            }
        }
        let summary: SDOpenedSession = try SDFFI.call(raw)
        guard let handle else {
            throw SDBackendError(code: "session_invalid", message: "Backend opened no session handle")
        }
        return SDRSDSession(handle: handle, summary: summary)
    }

    private init(handle: OpaquePointer, summary: SDOpenedSession) {
        self.handle = handle
        self.summary = summary
    }

    deinit {
        close()
    }

    func close() {
        guard let handle else { return }
        self.handle = nil
        let raw = sd_session_close(handle)
        if let raw { sd_string_free(raw) }
    }

    private func requireHandle() throws -> OpaquePointer {
        guard let handle else {
            throw SDBackendError(code: "session_invalid", message: "The RSD session is closed")
        }
        return handle
    }

    func diagnostics() throws -> SDRSDDiagnostics {
        try SDFFI.call(sd_session_diagnostics(try requireHandle()))
    }

    func install(ipaPath: String, bundleID: String) throws {
        let handle = try requireHandle()
        let raw: UnsafeMutablePointer<CChar>? = ipaPath.withCString { path in
            bundleID.withCString { bundle in
                sd_install(handle, path, bundle, false)
            }
        }
        let _: SDInstallResult = try SDFFI.call(raw)
    }

    func upgrade(ipaPath: String, bundleID: String) throws {
        let handle = try requireHandle()
        let raw: UnsafeMutablePointer<CChar>? = ipaPath.withCString { path in
            bundleID.withCString { bundle in
                sd_install(handle, path, bundle, true)
            }
        }
        let _: SDInstallResult = try SDFFI.call(raw)
    }

    func launch(bundleID: String) throws -> SDLaunchOutcome {
        let handle = try requireHandle()
        let raw: UnsafeMutablePointer<CChar>? = bundleID.withCString { bundle in
            sd_launch(handle, bundle)
        }
        let result: SDLaunchResult = try SDFFI.call(raw)
        return SDLaunchOutcome(pid: result.pid, method: result.method)
    }

    func processes(bundleID: String) throws -> [SDProcessInfo] {
        let handle = try requireHandle()
        let raw: UnsafeMutablePointer<CChar>? = bundleID.withCString { bundle in
            sd_list_processes(handle, bundle)
        }
        let result: SDProcessList = try SDFFI.call(raw)
        return result.processes
    }

    func readDocument(bundleID: String, path: String, maxBytes: Int = 262_144) throws -> SDDocumentPayload {
        let handle = try requireHandle()
        let raw: UnsafeMutablePointer<CChar>? = bundleID.withCString { bundle in
            path.withCString { remote in
                sd_read_document(handle, bundle, remote, maxBytes)
            }
        }
        return try SDFFI.call(raw)
    }

    func downloadDocument(
        bundleID: String,
        path: String,
        to localURL: URL,
        maxBytes: UInt64
    ) throws -> SDDownloadedDocument {
        let handle = try requireHandle()
        let raw: UnsafeMutablePointer<CChar>? = bundleID.withCString { bundle in
            path.withCString { remote in
                localURL.path.withCString { local in
                    sd_download_document(handle, bundle, remote, local, maxBytes)
                }
            }
        }
        return try SDFFI.call(raw)
    }

    func uninstall(bundleID: String) throws {
        let handle = try requireHandle()
        let raw: UnsafeMutablePointer<CChar>? = bundleID.withCString { bundle in
            sd_uninstall(handle, bundle)
        }
        let _: SDUninstallResult = try SDFFI.call(raw)
    }
}

private struct SDInstallResult: Decodable {
    let bundleId: String
    let updated: Bool
}

struct SDLaunchOutcome: Equatable, Sendable {
    let pid: UInt32
    let method: String
}

private struct SDLaunchResult: Decodable {
    let bundleId: String
    let pid: UInt32
    let method: String
}

private struct SDUninstallResult: Decodable {
    let bundleId: String
    let uninstalled: Bool
}

extension SDRSDSession: SDHelperResultSession {}
