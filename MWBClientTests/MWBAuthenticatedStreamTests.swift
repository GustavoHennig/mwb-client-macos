import Foundation
import XCTest
@testable import MWBClient

/// Swift counterpart of PowerToys' `AuthenticatedStreamTests`
/// (MouseWithoutBorders.UnitTests/AuthenticatedStreamTests.cs): same pairing
/// key, same scenarios, down to the synthetic payloads.
final class MWBAuthenticatedStreamTests: XCTestCase {

    private static let pairingKey = "SYNTHETIC-STREAM-TEST"

    // MARK: Session helpers

    /// Opens both endpoints of a fresh session at the same time, as two PCs do.
    private func withSession(
        isClipboard: Bool = false,
        clientKey: String = pairingKey,
        serverKey: String = pairingKey,
        serverChannel: MWBAuthenticatedStream.Channel? = nil,
        serverRole: MWBAuthenticatedStream.Role = .server,
        _ check: (MWBAuthenticatedStream, MWBAuthenticatedStream, PipeTransport, PipeTransport) async throws -> Void
    ) async throws {
        let (clientTransport, serverTransport) = PipeTransport.pair()
        let channel: MWBAuthenticatedStream.Channel = isClipboard ? .clipboard : .message
        async let clientSession = MWBAuthenticatedStream.open(
            transport: clientTransport, role: .client, channel: channel, pairingKey: clientKey)
        async let serverSession = MWBAuthenticatedStream.open(
            transport: serverTransport, role: serverRole, channel: serverChannel ?? channel, pairingKey: serverKey)
        let (client, server) = try await (clientSession, serverSession)
        try await check(client, server, clientTransport, serverTransport)
        client.close()
        server.close()
    }

    /// Runs `open` and returns what it threw, so both endpoints of a rejected
    /// session can be observed.
    private func openError(
        _ transport: PipeTransport,
        role: MWBAuthenticatedStream.Role,
        channel: MWBAuthenticatedStream.Channel,
        pairingKey: String
    ) async -> Error? {
        do {
            let stream = try await MWBAuthenticatedStream.open(
                transport: transport, role: role, channel: channel, pairingKey: pairingKey)
            stream.close()
            return nil
        } catch {
            return error
        }
    }

    private func assertRejected(
        _ expected: MWBStreamError,
        clientChannel: MWBAuthenticatedStream.Channel = .message,
        serverChannel: MWBAuthenticatedStream.Channel = .message,
        serverRole: MWBAuthenticatedStream.Role = .server,
        clientKey: String = pairingKey,
        serverKey: String = pairingKey,
        file: StaticString = #filePath,
        line: UInt = #line
    ) async {
        let (clientTransport, serverTransport) = PipeTransport.pair()
        async let clientResult = openError(clientTransport, role: .client, channel: clientChannel, pairingKey: clientKey)
        async let serverResult = openError(serverTransport, role: serverRole, channel: serverChannel, pairingKey: serverKey)
        let clientError = await clientResult
        let serverError = await serverResult
        XCTAssertEqual(clientError as? MWBStreamError, expected, "The client must reject the session", file: file, line: line)
        XCTAssertEqual(serverError as? MWBStreamError, expected, "The server must reject the session", file: file, line: line)
    }

    /// Reads the payload two bytes at a time, then requires the authenticated end of stream.
    private func assertPayload(
        _ stream: MWBAuthenticatedStream,
        _ expected: Data,
        file: StaticString = #filePath,
        line: UInt = #line
    ) async throws {
        var actual = Data()
        while actual.count < expected.count {
            let count = try await stream.readExact(min(2, expected.count - actual.count))
            XCTAssertFalse(count.isEmpty, "The stream ended early", file: file, line: line)
            actual += count
        }
        XCTAssertEqual(actual, expected, file: file, line: line)
        await assertThrows(.endOfStream, "The authenticated end of the stream", file: file, line: line) {
            _ = try await stream.readExact(1)
        }
    }

    private func assertThrows(
        _ expected: MWBStreamError,
        _ description: String,
        file: StaticString = #filePath,
        line: UInt = #line,
        _ body: () async throws -> Void
    ) async {
        do {
            try await body()
            XCTFail("Expected \(expected): \(description)", file: file, line: line)
        } catch let error as MWBStreamError {
            XCTAssertEqual(error, expected, description, file: file, line: line)
        } catch {
            XCTFail("Expected \(expected), got \(error): \(description)", file: file, line: line)
        }
    }

    // MARK: PartialReadsPreserveBothDirectionsAndAuthenticatedEndOfStream

    func testPartialReadsPreserveBothDirectionsAndAuthenticatedEndOfStream() async throws {
        let cases: [(isClipboard: Bool, key: String)] = [
            (false, Self.pairingKey),
            (true, Self.pairingKey),
            // A pairing key that is not plain ASCII: PBKDF2 takes its UTF-8 bytes.
            (false, "短鍵"),
        ]

        for c in cases {
            try await withSession(isClipboard: c.isClipboard, clientKey: c.key, serverKey: c.key) { client, server, _, _ in
                try client.send(Data("abc".utf8))
                try client.send(Data("defgh".utf8))
                try await client.completeWriting()
                try await self.assertPayload(server, Data("abcdefgh".utf8))

                try server.send(Data("reply".utf8))
                try await server.completeWriting()
                try await self.assertPayload(client, Data("reply".utf8))
            }
        }
    }

    // MARK: ReconnectingWithTheSameKeyRenewsBothHandshakes

    func testReconnectingWithTheSameKeyRenewsBothHandshakes() async throws {
        var firstClientHello = Data()
        var firstServerHello = Data()

        try await withSession { _, _, clientTransport, serverTransport in
            firstClientHello = clientTransport.writes[0]
            firstServerHello = serverTransport.writes[0]
            XCTAssertEqual(firstClientHello.count, MWBConstants.helloLength)
            XCTAssertEqual(firstServerHello.count, MWBConstants.helloLength)
        }

        try await withSession { client, server, clientTransport, serverTransport in
            XCTAssertNotEqual(firstClientHello, clientTransport.writes[0], "A new session brings a fresh client hello")
            XCTAssertNotEqual(firstServerHello, serverTransport.writes[0], "A new session brings a fresh server hello")
            try client.send(Data("new".utf8))
            try await client.completeWriting()
            try await self.assertPayload(server, Data("new".utf8))
        }
    }

    // MARK: DifferentPairingKeysFailOnBothSides

    func testDifferentPairingKeysFailOnBothSides() async {
        await assertRejected(.authenticationFailed, serverKey: "OTHER-SYNTHETIC-KEY")
    }

    // MARK: DifferentChannelPurposesCannotEstablishASession

    func testDifferentChannelPurposesCannotEstablishASession() async {
        await assertRejected(.channelOrRoleMismatch, serverChannel: .clipboard)
    }

    // MARK: MatchingRolesCannotEstablishASession

    func testMatchingRolesCannotEstablishASession() async {
        await assertRejected(.channelOrRoleMismatch, serverRole: .client)
    }

    // MARK: UnsupportedProtocolStopsAfterTheInitialWrite

    /// A peer on an older PowerToys never says "MWB\x01". The only thing this
    /// side must have put on the wire is its own hello.
    func testUnsupportedProtocolStopsAfterTheInitialWrite() async {
        for legacyFormat in [false, true] {
            let peer = PipeTransport()
            var hello = MWBAuthenticatedStream.makeHello(role: .client, channel: .message, challenge: Data(count: 32))
            // The version ends the common prefix immediately before the channel purpose.
            let clipboardHello = MWBAuthenticatedStream.makeHello(role: .client, channel: .clipboard, challenge: Data(count: 32))
            let prefixLength = zip(hello, clipboardHello).prefix(while: { $0 == $1 }).count
            hello[legacyFormat ? 0 : prefixLength - 1] ^= 1
            peer.inject(hello)
            peer.close()

            await assertThrows(.unsupportedProtocolVersion, "A peer without the MWB\\x01 tag", file: #filePath, line: #line) {
                _ = try await MWBAuthenticatedStream.open(
                    transport: peer, role: .server, channel: .message, pairingKey: Self.pairingKey)
            }
            XCTAssertEqual(peer.writes.count, 1, "Nothing follows the hello")
            XCTAssertEqual(peer.writes.first?.count, MWBConstants.helloLength)
        }
    }

    // MARK: IncompleteSetupClosesTheTransport

    func testIncompleteSetupClosesTheTransport() async {
        let peer = PipeTransport()
        // One byte short of a hello: the setup must give up and close.
        peer.inject(MWBAuthenticatedStream.makeHello(role: .client, channel: .message, challenge: Data(count: 32)).dropLast())
        peer.close()

        await assertThrows(.connectionClosed, "A truncated hello", file: #filePath, line: #line) {
            _ = try await MWBAuthenticatedStream.open(
                transport: peer, role: .server, channel: .message, pairingKey: Self.pairingKey)
        }
        XCTAssertEqual(peer.writes.count, 1, "The hello was sent before the peer turned out to be mute")
    }

    // MARK: DisposalWithoutCompletionIsNotAuthenticatedEndOfStream

    func testDisposalWithoutCompletionIsNotAuthenticatedEndOfStream() async throws {
        try await withSession { client, server, _, _ in
            client.close()
            await self.assertThrows(.connectionClosed, "Closing is not the authenticated end of the stream") {
                _ = try await server.readExact(1)
            }
        }
    }

    // MARK: AlteredRecordFailsBeforeReturningAnyData

    func testAlteredRecordFailsBeforeReturningAnyData() async throws {
        for reverse in [false, true] {
            try await withSession { client, server, clientTransport, serverTransport in
                let (sender, receiver, senderTransport, receiverTransport) = reverse
                    ? (server, client, serverTransport, clientTransport)
                    : (client, server, clientTransport, serverTransport)

                // Cut the wire and capture the record the sender puts on it.
                senderTransport.forwards = false
                try sender.send(Data([42]))
                guard var record = senderTransport.writes.last else {
                    return XCTFail("The sender wrote no record")
                }
                XCTAssertGreaterThan(record.count, MWBConstants.gcmTagLength)

                record[record.count - 1] ^= 1
                receiverTransport.inject(record)
                await self.assertThrows(.authenticationFailed, "An altered record") {
                    _ = try await receiver.readExact(1)
                }
            }
        }
    }

    // MARK: RepeatedRecordIsNotDeliveredTwice

    func testRepeatedRecordIsNotDeliveredTwice() async throws {
        for reverse in [false, true] {
            try await withSession { client, server, clientTransport, serverTransport in
                let (sender, receiver, senderTransport, receiverTransport) = reverse
                    ? (server, client, serverTransport, clientTransport)
                    : (client, server, clientTransport, serverTransport)

                senderTransport.forwards = false
                try sender.send(Data([42]))
                guard let record = senderTransport.writes.last else {
                    return XCTFail("The sender wrote no record")
                }

                receiverTransport.inject(record)
                receiverTransport.inject(record)
                let first = try await receiver.readExact(1)
                XCTAssertEqual(first, Data([42]))
                await self.assertThrows(.authenticationFailed, "The same record a second time") {
                    _ = try await receiver.readExact(1)
                }
            }
        }
    }

    // MARK: PreviousSessionRecordFailsAtTheSamePositionAfterReconnect

    func testPreviousSessionRecordFailsAtTheSamePositionAfterReconnect() async throws {
        for reverse in [false, true] {
            var previous = Data()
            try await withSession { client, server, clientTransport, serverTransport in
                let senderTransport = reverse ? serverTransport : clientTransport
                senderTransport.forwards = false
                try (reverse ? server : client).send(Data([42]))
                previous = senderTransport.writes.last ?? Data()
            }

            try await withSession { client, server, clientTransport, serverTransport in
                let (receiver, senderTransport, receiverTransport) = reverse
                    ? (client, serverTransport, clientTransport)
                    : (server, clientTransport, serverTransport)
                senderTransport.forwards = false
                try (reverse ? server : client).send(Data([42]))
                XCTAssertNotEqual(previous, senderTransport.writes.last, "A new session rekeys every record")

                receiverTransport.inject(previous)
                await self.assertThrows(.authenticationFailed, "A record of the previous session") {
                    _ = try await receiver.readExact(1)
                }
            }
        }
    }

    // MARK: Hello layout

    func testHelloMatchesTheReferenceLayout() {
        let challenge = Data((0..<32).map { UInt8($0) })

        let clientHello = MWBAuthenticatedStream.makeHello(role: .client, channel: .message, challenge: challenge)
        XCTAssertEqual(clientHello, Data("MWB\u{01}".utf8) + Data([0, 1]) + challenge)

        let serverHello = MWBAuthenticatedStream.makeHello(role: .server, channel: .clipboard, challenge: challenge)
        XCTAssertEqual(serverHello, Data("MWB\u{01}".utf8) + Data([1, 0]) + challenge)
        XCTAssertEqual(serverHello.count, MWBConstants.helloLength)

        XCTAssertNoThrow(try MWBAuthenticatedStream.validate(remoteHello: clientHello, role: .server, channel: .message))
        XCTAssertNoThrow(try MWBAuthenticatedStream.validate(remoteHello: serverHello, role: .client, channel: .clipboard))
    }

    func testHelloWithoutTheVersionTagIsAnOlderPeer() {
        // Every bit of the tag, in every tag position, means "not MWB\x01".
        for position in 0..<4 {
            for bit in 0..<8 {
                var hello = MWBAuthenticatedStream.makeHello(role: .client, channel: .message, challenge: Data(count: 32))
                hello[position] ^= UInt8(1 << bit)
                XCTAssertThrowsError(try MWBAuthenticatedStream.validate(remoteHello: hello, role: .server, channel: .message)) { error in
                    XCTAssertEqual(error as? MWBStreamError, .unsupportedProtocolVersion)
                }
            }
        }
    }

    func testHelloWithAnotherChannelOrRoleIsRejected() {
        let good = MWBAuthenticatedStream.makeHello(role: .client, channel: .message, challenge: Data(count: 32))
        for (channel, role) in [(1, 1), (0, 0), (1, 0)] {
            var hello = good
            hello[4] = UInt8(channel)
            hello[5] = UInt8(role)
            XCTAssertThrowsError(try MWBAuthenticatedStream.validate(remoteHello: hello, role: .server, channel: .message)) { error in
                XCTAssertEqual(error as? MWBStreamError, .channelOrRoleMismatch)
            }
        }
    }

    func testEveryHelloBringsAFreshChallenge() {
        let a = MWBAuthenticatedStream.makeHello(role: .client, channel: .message)
        let b = MWBAuthenticatedStream.makeHello(role: .client, channel: .message)
        XCTAssertEqual(a.dropLast(MWBConstants.helloChallengeLength), b.dropLast(MWBConstants.helloChallengeLength), "Everything but the challenge is fixed")
        XCTAssertNotEqual(a, b, "The challenge is random")
    }

    // MARK: Records

    func testLargeWritesAreSplitInto16KiBRecords() async throws {
        try await withSession { client, _, clientTransport, _ in
            clientTransport.forwards = false
            let payload = Data(repeating: 7, count: MWBConstants.maxRecordPayload * 2 + 5)
            try client.send(payload)

            // writes: the hello, record zero, then one record per chunk.
            XCTAssertEqual(clientTransport.writes.count, 2 + 3)
            XCTAssertEqual(
                clientTransport.writes.dropFirst(2).map(\.count),
                [MWBConstants.maxRecordPayload, MWBConstants.maxRecordPayload, 5].map {
                    MWBConstants.recordHeaderLength + $0 + MWBConstants.gcmTagLength
                }
            )

            try await client.completeWriting()
            XCTAssertEqual(clientTransport.writes.last?.count, MWBConstants.recordHeaderLength + MWBConstants.gcmTagLength, "The end of stream is an empty record")
        }
    }

    func testWritingAfterTheEndOfStreamIsRefused() async throws {
        try await withSession { client, _, _, _ in
            try await client.completeWriting()
            XCTAssertThrowsError(try client.send(Data([1]))) { error in
                XCTAssertEqual(error as? MWBStreamError, .closed)
            }
        }
    }

    // MARK: Message frames

    func testMessageFrameRoundTripsOneRecordPerFrame() async throws {
        let magic = UInt32(0x2F867E6D)
        let hello = HandshakeHandler.makeHelloPacket(machineName: "WIN-REF", machineID: MachineID(rawValue: 2))
        var mouse = MWBPacket()
        mouse.type = PackageType.mouse.rawValue
        mouse.src = MachineID(rawValue: 1)
        mouse.des = .all
        mouse.id = 77

        try await withSession { client, server, clientTransport, _ in
            try client.sendMessageFrame(hello, magicNumber: magic)
            try client.sendMessageFrame(mouse, magicNumber: magic)

            // WriteMessageFrame sends a whole frame as one record: 2-byte length, payload, tag.
            XCTAssertEqual(clientTransport.writes.dropFirst(2).map(\.count), [
                MWBConstants.recordHeaderLength + MWBConstants.bigPacketSize + MWBConstants.gcmTagLength,
                MWBConstants.recordHeaderLength + MWBConstants.smallPacketSize + MWBConstants.gcmTagLength,
            ])

            let identified = try await server.readMessageFrame(magicNumber: magic)
            XCTAssertEqual(identified.type, PackageType.handshake.rawValue)
            // ProcessReceivedDataEx clears the checksum and magic bytes once verified.
            XCTAssertEqual(identified.checksum, 0)
            XCTAssertEqual(identified.magic0, 0)
            XCTAssertEqual(identified.magic1, 0)
            XCTAssertEqual(HandshakeHandler.identifyPeer(in: identified), HandshakeHandler.PeerIdentity(machineID: MachineID(rawValue: 2), machineName: "WIN-REF"))

            let received = try await server.readMessageFrame(magicNumber: magic)
            XCTAssertEqual(received.type, PackageType.mouse.rawValue)
            XCTAssertEqual(received.id, 77)
            XCTAssertEqual(received.src, MachineID(rawValue: 1))
            XCTAssertEqual(received.des, MachineID.all)
        }
    }

    func testFrameWithAnotherMagicNumberOrACorruptedByteIsRejected() async throws {
        let magic = UInt32(0x2F867E6D)
        var mouse = MWBPacket()
        mouse.type = PackageType.mouse.rawValue

        // Another security key: the magic number embedded in the frame does not match.
        try await withSession { client, server, _, _ in
            try client.sendMessageFrame(mouse, magicNumber: magic ^ 0x0001_0000)
            await self.assertThrows(.invalidMessageFrame, "A frame sealed for another security key") {
                _ = try await server.readMessageFrame(magicNumber: magic)
            }
        }

        // A byte changed after the checksum was computed.
        try await withSession { client, server, _, _ in
            mouse.id = 77
            mouse.setMagic(magic)
            _ = mouse.computeChecksum()
            mouse.src = MachineID(rawValue: 9)
            try client.send(mouse.transmittedData)
            await self.assertThrows(.invalidMessageFrame, "A corrupted frame") {
                _ = try await server.readMessageFrame(magicNumber: magic)
            }
        }
    }

    // MARK: Identification

    func testExchangeIdentificationRunsTheSameWayOnBothRoles() async throws {
        try await withSession { client, server, _, _ in
            async let mac = client.exchangeIdentification(localName: "MacBook", localID: MachineID(rawValue: 3), magicNumber: 0x2F867E6D)
            async let pc = server.exchangeIdentification(localName: "WIN-REF", localID: MachineID(rawValue: 2), magicNumber: 0x2F867E6D)
            let (identifiedByPC, identifiedByMac) = try await (mac, pc)

            XCTAssertEqual(identifiedByPC, HandshakeHandler.PeerIdentity(machineID: MachineID(rawValue: 2), machineName: "WIN-REF"))
            XCTAssertEqual(identifiedByMac, HandshakeHandler.PeerIdentity(machineID: MachineID(rawValue: 3), machineName: "MacBook"))
        }
    }

    func testPeerWithoutAValidIdentificationIsRefused() async throws {
        let magic = UInt32(0x2F867E6D)
        var imposter = MWBPacket()
        imposter.type = PackageType.heartbeat.rawValue // not a Handshake

        try await withSession { client, server, _, _ in
            try client.sendMessageFrame(imposter, magicNumber: magic)
            await self.assertThrows(.invalidRecord("The authenticated peer did not provide a valid machine identification."), "A heartbeat where the identification belongs") {
                _ = try await server.exchangeIdentification(localName: "MacBook", localID: MachineID(rawValue: 3), magicNumber: magic)
            }
        }
    }
}
