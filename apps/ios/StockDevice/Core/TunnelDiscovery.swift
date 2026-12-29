import Foundation
import Network

enum SDTunnelEndpointSource: String, Codable, Equatable {
    case bonjour
    case fallback
    case manual
}

struct SDTunnelEndpoint: Codable, Equatable {
    let ipv4: String
    let port: UInt16
    let source: SDTunnelEndpointSource
}

/// Detects an already-running local packet tunnel and the RemotePairing
/// endpoint reachable through it. This subsystem never creates a VPN itself.
enum SDTunnelDefaults {
    static let localIPv4 = "10.7.0.1"
    static let remotePairingFallbackPort: UInt16 = 49152
    static let manualPortPreferenceKey = "stock-device.remote-pairing-port"
}

final class SDTunnelDiscovery: @unchecked Sendable {
    static let serviceType = "_remotepairing._tcp"

    /// Confirms a TCP connection can be opened through the external tunnel.
    static func probe(ipv4: String, port: UInt16, timeout: TimeInterval = 2.5) -> Bool {
        guard port != 0, let nwPort = NWEndpoint.Port(rawValue: port) else { return false }
        let connection = NWConnection(
            host: NWEndpoint.Host(ipv4),
            port: nwPort,
            using: .tcp
        )
        let finished = DispatchSemaphore(value: 0)
        let lock = NSLock()
        var settled = false
        var reachable = false

        func settle(_ value: Bool) {
            lock.lock()
            let first = !settled
            if first {
                settled = true
                reachable = value
            }
            lock.unlock()
            if first {
                connection.cancel()
                finished.signal()
            }
        }

        connection.stateUpdateHandler = { state in
            switch state {
            case .ready: settle(true)
            case .waiting: settle(true) // a reachable local listener can wait for a route
            case .failed, .cancelled: settle(false)
            default: break
            }
        }
        connection.start(queue: DispatchQueue(label: "local.ipalab.stockdevice.probe"))
        if finished.wait(timeout: .now() + timeout) == .timedOut {
            settle(false)
        }
        lock.lock()
        let value = reachable
        lock.unlock()
        return value

    }

    /// Resolves a RemotePairing port exposed by an external local tunnel.
    /// Uses an optional explicit port, then loopback-preferred Bonjour
    /// (`_remotepairing._tcp`), then the public 49152 fallback. The result is
    /// returned only after a TCP reachability check through the tunnel.
    static func resolve(manualPort: UInt16? = nil, timeout: TimeInterval = 4.0) -> SDTunnelEndpoint? {
        if let manualPort {
            guard probe(ipv4: SDTunnelDefaults.localIPv4, port: manualPort) else { return nil }
            return SDTunnelEndpoint(
                ipv4: SDTunnelDefaults.localIPv4,
                port: manualPort,
                source: .manual
            )
        }

        if let bonjourPort = SDLoopbackBonjourResolver.resolve(timeout: min(timeout, 2.5)),
           probe(ipv4: SDTunnelDefaults.localIPv4, port: bonjourPort) {
            return SDTunnelEndpoint(
                ipv4: SDTunnelDefaults.localIPv4,
                port: bonjourPort,
                source: .bonjour
            )
        }

        let fallback = SDTunnelDefaults.remotePairingFallbackPort
        if probe(ipv4: SDTunnelDefaults.localIPv4, port: fallback) {
            return SDTunnelEndpoint(
                ipv4: SDTunnelDefaults.localIPv4,
                port: fallback,
                source: .fallback
            )
        }
        return nil
    }
}

/// Finds the port behind the `_remotepairing._tcp` service by resolving a
/// connection to a loopback-advertised endpoint with Network.framework.
private final class SDLoopbackBonjourResolver: @unchecked Sendable {
    private let queue = DispatchQueue(label: "local.ipalab.stockdevice.bonjour")
    private let finished = DispatchSemaphore(value: 0)
    private let lock = NSLock()
    private var browser: NWBrowser?
    private var connection: NWConnection?
    private var didFinish = false
    private var selectedLoopback = false
    private var resolvedPort: UInt16?

    static func resolve(timeout: TimeInterval) -> UInt16? {
        let worker = SDLoopbackBonjourResolver()
        worker.queue.async { worker.start() }
        _ = worker.finished.wait(timeout: .now() + timeout)
        worker.lock.lock()
        defer { worker.lock.unlock() }
        worker.finishLocked()
        return worker.resolvedPort
    }

    private func start() {
        let parameters = NWParameters.tcp
        parameters.includePeerToPeer = true
        let browser = NWBrowser(
            for: .bonjour(type: SDTunnelDiscovery.serviceType, domain: "local."),
            using: parameters
        )
        self.browser = browser
        browser.browseResultsChangedHandler = { [weak self] results, _ in
            guard let self else { return }
            let candidates = results.compactMap { result -> (endpoint: NWEndpoint, loopback: Bool)? in
                guard case .service = result.endpoint else { return nil }
                let loopback = result.interfaces.contains { $0.name.hasPrefix("lo") }
                return (result.endpoint, loopback)
            }
            guard let selected = candidates.first(where: { $0.loopback }) ?? candidates.first else { return }
            self.lock.lock()
            guard !self.didFinish, !self.selectedLoopback else {
                self.lock.unlock()
                return
            }
            self.selectedLoopback = selected.loopback
            self.lock.unlock()

            self.connection?.cancel()
            let connection = NWConnection(to: selected.endpoint, using: parameters)
            self.connection = connection
            connection.pathUpdateHandler = { [weak self, weak connection] path in
                guard let self, let connection, self.connection === connection,
                      path.status == .satisfied else { return }
                self.recordPort(from: connection)
            }
            connection.stateUpdateHandler = { [weak self, weak connection] state in
                guard let self, let connection, self.connection === connection else { return }
                switch state {
                case .ready, .waiting: self.recordPort(from: connection)
                case .failed: self.lock.lock(); self.finishLocked(); self.lock.unlock()
                default: break
                }
            }
            connection.start(queue: self.queue)
        }
        browser.stateUpdateHandler = { [weak self] state in
            if case .failed = state {
                self?.lock.lock(); self?.finishLocked(); self?.lock.unlock()
            }
        }
        browser.start(queue: queue)
    }

    private func recordPort(from connection: NWConnection) {
        guard case .hostPort(_, let port)? = connection.currentPath?.remoteEndpoint,
              port.rawValue != 0 else { return }
        lock.lock()
        if !didFinish {
            resolvedPort = port.rawValue
            finishLocked()
        }
        lock.unlock()
    }

    private func finishLocked() {
        guard !didFinish else { return }
        didFinish = true
        browser?.cancel()
        connection?.cancel()
        finished.signal()
    }
}
