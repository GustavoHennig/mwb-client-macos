import Foundation
import Network
import XCTest
@testable import MWBClient

/// The outbound session against a PowerToys peer over real TCP.
final class NetworkIntegrationTests: XCTestCase {

    private let key = "SYNTHETIC-STREAM-TEST"

    private func waitForConnection(_ manager: NetworkManager, timeout: TimeInterval = 5) async throws {
        let deadline = ContinuousClock.now + .seconds(timeout)
        while ContinuousClock.now < deadline {
            if await manager.state == .connected {
                return
            }
            try await Task.sleep(for: .milliseconds(20))
        }
        let reason = await manager.failureReason
        XCTFail("The manager did not connect: \(reason)")
    }

    /// Each PowerToys write is one record holding one frame; the client must
    /// recover both kinds of frame, 32- and 64-byte, in both directions.
    func testInputFramesFlowBothWaysOverTCP() async throws {
        let peer = try MockPowerToysPeer(securityKey: key, machineName: "WIN-REF", machineID: MachineID(rawValue: 2))
        try await peer.start()
        defer { peer.stop() }

        let magic = MWBCrypto.magicNumber(for: key)
        let keyboardReceived = XCTestExpectation(description: "Client dispatched the remote keystroke")
        let mouseArrived = XCTestExpectation(description: "Peer read the client's mouse frame")

        peer.onSession { stream in
            var key = MWBPacket()
            key.type = PackageType.keyboard.rawValue
            key.src = MachineID(rawValue: 2)
            key.des = MachineID(rawValue: 3)
            key.id = UInt32.random(in: 0x1000..<0x7FFF)
            KeyboardData(vkCode: 0x41, flags: 0).write(to: &key)

            do {
                try stream.sendMessageFrame(key, magicNumber: magic)
                let mouse = try await stream.readMessageFrame(magicNumber: magic)
                XCTAssertEqual(mouse.type, PackageType.mouse.rawValue)
                XCTAssertEqual(mouse.src, MachineID(rawValue: 3))
                let data = MouseData(from: mouse)
                XCTAssertEqual(data.x, 321)
                XCTAssertEqual(data.y, 123)
                mouseArrived.fulfill()
            } catch {
                XCTFail("Peer session failed: \(error)")
            }
        }

        let manager = NetworkManager(
            host: "127.0.0.1", port: peer.port, securityKey: key,
            machineID: MachineID(rawValue: 3), machineName: "MacBook")
        await manager.setCallbacks(
            onMouse: { _ in },
            onKeyboard: { data in
                XCTAssertEqual(data.vkCode, 0x41)
                keyboardReceived.fulfill()
            })
        await manager.connect()
        defer { Task { await manager.disconnect() } }
        try await waitForConnection(manager)

        var mouse = MWBPacket()
        mouse.type = PackageType.mouse.rawValue
        mouse.src = MachineID(rawValue: 3)
        mouse.des = MachineID.all
        MouseData(x: 321, y: 123, wheelDelta: 0, dwFlags: 0x0201).write(to: &mouse)
        await manager.sendPacket(mouse)

        await fulfillment(of: [keyboardReceived, mouseArrived], timeout: 5)
    }

    /// Matrix packages are 64 bytes and carry a machine name each; the fourth
    /// one completes the layout (MachineStuff.UpdateMachineMatrix).
    func testMatrixUpdateTriggersCallback() async throws {
        // Clear MachinePool to avoid interference from previous tests or background activity
        MachinePool.shared.clear()

        let peer = try MockPowerToysPeer(securityKey: key, machineName: "WIN-REF", machineID: MachineID(rawValue: 2))
        try await peer.start()
        defer { peer.stop() }

        let magic = MWBCrypto.magicNumber(for: key)
        let matrixReceived = XCTestExpectation(description: "NetworkManager received 4 matrix packets and triggered callback")

        peer.onSession { stream in
            let names = ["M1", "M2", "M3", "M4"]
            for i in 0..<4 {
                var pkt = MWBPacket()
                pkt.type = 134 // Matrix (128) | Swap (2) | TwoRow (4)
                pkt.id = UInt32.random(in: 0x1000..<0x7FFF)
                pkt.src = MachineID(rawValue: UInt32(i + 1))
                pkt.des = .all
                pkt.machineName = names[i]
                do {
                    try stream.sendMessageFrame(pkt, magicNumber: magic)
                } catch {
                    XCTFail("Peer could not send matrix packet \(i): \(error)")
                    return
                }
            }
        }

        let manager = NetworkManager(
            host: "127.0.0.1", port: peer.port, securityKey: key,
            machineID: MachineID(rawValue: 3), machineName: "MacBook")
        await manager.setCallbacks(
            onMouse: { _ in },
            onKeyboard: { _ in },
            onMatrixUpdate: { matrix, oneRow, circle in
                guard matrix == ["M1", "M2", "M3", "M4"] else {
                    XCTFail("Unexpected matrix: \(matrix)")
                    return
                }
                XCTAssertFalse(oneRow)
                XCTAssertTrue(circle)
                matrixReceived.fulfill()
            })
        await manager.connect()
        defer { Task { await manager.disconnect() } }

        await fulfillment(of: [matrixReceived], timeout: 5)
    }

    /// After the identification a `Handshake` frame can only mean a broken
    /// peer: PowerToys closes such a connection (MainTCPRoutine).
    func testHandshakeAfterIdentificationEndsTheSession() async throws {
        let peer = try MockPowerToysPeer(securityKey: key, machineName: "WIN-REF", machineID: MachineID(rawValue: 2))
        try await peer.start()
        defer { peer.stop() }

        let magic = MWBCrypto.magicNumber(for: key)
        peer.onSession { stream in
            let stray = HandshakeHandler.makeHelloPacket(machineName: "WIN-REF", machineID: MachineID(rawValue: 2))
            try? stream.sendMessageFrame(stray, magicNumber: magic)
        }

        let manager = NetworkManager(
            host: "127.0.0.1", port: peer.port, securityKey: key,
            machineID: MachineID(rawValue: 3), machineName: "MacBook")
        await manager.setCallbacks(onMouse: { _ in }, onKeyboard: { _ in })
        await manager.connect()
        defer { Task { await manager.disconnect() } }

        // The stray frame is already waiting when the client enters its receive loop, so
        // `.connected` lasts microseconds: what can be observed is the reconnect.
        let deadline = ContinuousClock.now + .seconds(5)
        var state = await manager.state
        while state != .reconnecting, ContinuousClock.now < deadline {
            try await Task.sleep(for: .milliseconds(20))
            state = await manager.state
        }
        XCTAssertEqual(state, .reconnecting, "The session must not survive a second identification")
    }
}
