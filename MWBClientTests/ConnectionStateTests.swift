import Foundation
import Network
import XCTest
@testable import MWBClient

/// What the user sees of a connection attempt, end to end over TCP: the
/// outbound session must tell a PowerToys on another version, a wrong security
/// key and a healthy peer apart.
final class ConnectionStateTests: XCTestCase {

    private let key = "SYNTHETIC-STREAM-TEST"

    /// Polls the manager, which owns no notification for failures, until `done` or the timeout.
    private func waitFor(
        _ manager: NetworkManager,
        timeout: TimeInterval = 5,
        where done: @escaping (ConnectionState, ConnectionFailureReason) -> Bool
    ) async -> (state: ConnectionState, reason: ConnectionFailureReason) {
        let deadline = ContinuousClock.now + .seconds(timeout)
        while ContinuousClock.now < deadline {
            let state = await manager.state
            let reason = await manager.failureReason
            if done(state, reason) {
                return (state, reason)
            }
            try? await Task.sleep(for: .milliseconds(20))
        }
        return (await manager.state, await manager.failureReason)
    }

    private func settled(_ manager: NetworkManager) async -> (state: ConnectionState, reason: ConnectionFailureReason) {
        await waitFor(manager) { state, _ in state == .connected || state == .disconnected || state == .reconnecting }
    }

    func testConnectsAndIdentifiesThePeer() async throws {
        let peer = try MockPowerToysPeer(securityKey: key, machineName: "WIN-REF", machineID: MachineID(rawValue: 2))
        try await peer.start()
        defer { peer.stop() }

        let manager = NetworkManager(
            host: "127.0.0.1", port: peer.port, securityKey: key,
            machineID: MachineID(rawValue: 3), machineName: "MacBook")
        await manager.connect()
        defer { Task { await manager.disconnect() } }

        let (state, reason) = await settled(manager)
        XCTAssertEqual(state, .connected, "Failure: \(reason)")
        // The name comes from the peer's identification frame, before the first heartbeat.
        let name = await manager.connectedMachineName
        XCTAssertEqual(name, "WIN-REF")
        let peerID = await manager.peerMachineID
        XCTAssertEqual(peerID, MachineID(rawValue: 2))
    }

    func testWrongKeyIsReportedAsHandshakeFailure() async throws {
        let peer = try MockPowerToysPeer(securityKey: key)
        try await peer.start()
        defer { peer.stop() }

        let manager = NetworkManager(
            host: "127.0.0.1", port: peer.port, securityKey: "OTHER-SYNTHETIC-KEY",
            machineID: MachineID(rawValue: 3), machineName: "MacBook")
        await manager.connect()
        defer { Task { await manager.disconnect() } }

        let (state, reason) = await settled(manager)
        XCTAssertEqual(state, .disconnected, "A wrong key is not retried blindly")
        XCTAssertEqual(reason, .handshakeFailed)
    }

    func testPeerOnAnOlderProtocolIsReportedAsProtocolMismatch() async throws {
        // PowerToys before 0.103 answers a connection with the CBC header of its
        // own setup, never with "MWB\x01".
        let listener = try NWListener(using: .tcp, on: .any)
        try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Void, Error>) in
            let resumed = ResumeOnce()
            listener.stateUpdateHandler = { state in
                switch state {
                case .ready:
                    if !resumed.fired {
                        resumed.fired = true
                        continuation.resume()
                    }
                case .failed(let error):
                    if !resumed.fired {
                        resumed.fired = true
                        continuation.resume(throwing: error)
                    }
                default:
                    break
                }
            }
            listener.newConnectionHandler = { connection in
                connection.start(queue: .global())
                // Swallow this side's hello and answer like a PowerToys 0.101 machine would.
                connection.receive(minimumIncompleteLength: MWBConstants.helloLength, maximumLength: MWBConstants.helloLength) { _, _, _, _ in
                    var legacy = Data(count: MWBConstants.helloLength + 16)
                    for i in 0..<legacy.count {
                        legacy[i] = UInt8(truncatingIfNeeded: 0xA5 + i)
                    }
                    connection.send(content: legacy, completion: .contentProcessed { _ in
                        connection.cancel()
                    })
                }
            }
            listener.start(queue: .global())
        }
        defer { listener.cancel() }
        let port = try XCTUnwrap(listener.port?.rawValue)

        let manager = NetworkManager(
            host: "127.0.0.1", port: port, securityKey: key,
            machineID: MachineID(rawValue: 3), machineName: "MacBook")
        await manager.connect()
        defer { Task { await manager.disconnect() } }

        let (state, reason) = await settled(manager)
        XCTAssertEqual(state, .disconnected)
        XCTAssertEqual(reason, .protocolMismatch, "The UI tells the user to update both computers")
    }

    func testConnectionRefusedIsRetried() async throws {
        // A port that has just stopped listening: nothing answers there.
        let closed = try NWListener(using: .tcp, on: .any)
        let port = try await start(closed)
        closed.cancel()

        let manager = NetworkManager(
            host: "127.0.0.1", port: port, securityKey: key,
            machineID: MachineID(rawValue: 3), machineName: "MacBook")
        await manager.connect()
        defer { Task { await manager.disconnect() } }

        let (state, reason) = await waitFor(manager) { state, _ in state == .reconnecting || state == .disconnected }
        XCTAssertEqual(state, .reconnecting, "Nothing listening is worth retrying")
        XCTAssertEqual(reason, .connectionRefused)
    }

    /// Starts `listener` and returns the port it took. Nothing is accepted.
    private func start(_ listener: NWListener) async throws -> UInt16 {
        listener.newConnectionHandler = { $0.cancel() }
        try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Void, Error>) in
            let resumed = ResumeOnce()
            listener.stateUpdateHandler = { state in
                switch state {
                case .ready:
                    if !resumed.fired {
                        resumed.fired = true
                        continuation.resume()
                    }
                case .failed(let error):
                    if !resumed.fired {
                        resumed.fired = true
                        continuation.resume(throwing: error)
                    }
                default:
                    break
                }
            }
            listener.start(queue: .global())
        }
        return try XCTUnwrap(listener.port?.rawValue)
    }
}
