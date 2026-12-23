import Foundation
import Network

/// A miniature PowerToys machine for tests: accepts TCP connections on a
/// loopback port and authenticates them the way `SocketStuff.RunTcpConnection`
/// does (`AuthenticatedStream.Open`, then `OpenMessageConnection`).
final class MockPowerToysPeer: @unchecked Sendable {

    typealias SessionHandler = @Sendable (MWBAuthenticatedStream) async -> Void

    private let listener: NWListener
    private let securityKey: String
    private let machineName: String
    private let machineID: MachineID
    private let magic: UInt32

    private let lock = NSLock()
    private var sessionHandler: SessionHandler?
    private var connections: [NWConnection] = []

    /// The port the peer listens on; valid once `start()` has returned.
    private(set) var port: UInt16 = 0

    init(
        securityKey: String,
        machineName: String = "WIN-REF",
        machineID: MachineID = MachineID(rawValue: 2)
    ) throws {
        self.securityKey = securityKey
        self.machineName = machineName
        self.machineID = machineID
        self.magic = MWBCrypto.magicNumber(for: securityKey)
        self.listener = try NWListener(using: .tcp, on: .any)
        listener.newConnectionHandler = { [weak self] connection in
            Task { await self?.authenticate(connection) }
        }
    }

    func start() async throws {
        try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Void, Error>) in
            let resumed = ResumeOnce()
            listener.stateUpdateHandler = { [weak self] state in
                switch state {
                case .ready:
                    guard !resumed.fired else { return }
                    resumed.fired = true
                    self?.port = self?.listener.port?.rawValue ?? 0
                    continuation.resume()
                case .failed(let error):
                    guard !resumed.fired else { return }
                    resumed.fired = true
                    continuation.resume(throwing: error)
                default:
                    break
                }
            }
            listener.start(queue: .global(qos: .userInitiated))
        }
    }

    func stop() {
        listener.cancel()
        lock.lock()
        let open = connections
        connections.removeAll()
        lock.unlock()
        for connection in open {
            connection.cancel()
        }
    }

    /// Runs `handler` on every authenticated session, as PowerToys' receive loop would.
    func onSession(_ handler: @escaping SessionHandler) {
        lock.lock()
        sessionHandler = handler
        lock.unlock()
    }

    private func authenticate(_ connection: NWConnection) async {
        connection.start(queue: .global(qos: .userInitiated))
        let handler = lock.withLock {
            connections.append(connection)
            return sessionHandler
        }

        do {
            let stream = try await MWBAuthenticatedStream.open(
                transport: connection, role: .server, channel: .message, pairingKey: securityKey)
            let peer = try await stream.exchangeIdentification(localName: machineName, localID: machineID, magicNumber: magic)
            guard peer.machineID != machineID else {
                throw MWBStreamError.invalidRecord("Both machines picked the same ID")
            }
            await handler?(stream)
            // MainTCPRoutine keeps receiving until the other side hangs up; closing now
            // could discard what the handler just queued.
            _ = try? await stream.readExact(1)
            stream.close()
        } catch {
            connection.cancel()
        }
    }
}
