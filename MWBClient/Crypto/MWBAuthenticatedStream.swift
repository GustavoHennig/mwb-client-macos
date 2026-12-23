import CryptoKit
import Foundation
import Network
import os
import Security

// MARK: - Transport

/// Byte transport under the authenticated stream: the TCP connection in
/// production, an in-memory pipe in tests. Mirrors the `Stream transport`
/// parameter of `AuthenticatedStream.Open` in PowerToys.
protocol MWBByteTransport: AnyObject, Sendable {
    /// Reads at least one and at most `maxCount` bytes; nil at end of stream.
    func read(maxCount: Int) async throws -> Data?
    /// Writes all bytes in order, returning once they have been processed.
    func write(_ data: Data) async throws
    /// Queues the bytes without waiting for the socket.
    func send(_ data: Data)
    /// Aborts the transport; pending reads and writes fail.
    func close()
}

extension NWConnection: MWBByteTransport {
    func read(maxCount: Int) async throws -> Data? {
        try await withTaskCancellationHandler {
            try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Data?, Error>) in
                receive(minimumIncompleteLength: 1, maximumLength: maxCount) { data, _, isComplete, error in
                    switch (error, data, isComplete) {
                    case (let error?, _, _):
                        continuation.resume(throwing: error)
                    case (nil, let data?, true):
                        // The last chunk can arrive together with the end-of-stream flag.
                        continuation.resume(returning: data.isEmpty ? nil : data)
                    case (nil, nil, true):
                        continuation.resume(returning: nil)
                    case (nil, let data?, false):
                        continuation.resume(returning: data)
                    case (nil, nil, false):
                        continuation.resume(returning: Data())
                    }
                }
            }
        } onCancel: {
            self.cancel()
        }
    }

    func write(_ data: Data) async throws {
        try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Void, Error>) in
            send(content: data, completion: .contentProcessed { error in
                if let error {
                    continuation.resume(throwing: error)
                } else {
                    continuation.resume()
                }
            })
        }
    }

    func send(_ data: Data) {
        send(content: data, completion: .contentProcessed { error in
            if let error {
                mwbError(MWBLog.network, "Send failed: \(error.localizedDescription)")
            }
        })
    }

    func close() {
        cancel()
    }
}

// MARK: - Errors

enum MWBStreamError: Error, Equatable {
    /// The peer's hello does not start with the protocol tag: it runs another PowerToys version.
    case unsupportedProtocolVersion
    case channelOrRoleMismatch
    /// A record failed its tag check: the peer does not hold the pairing key,
    /// or the record was altered, repeated or reordered.
    case authenticationFailed
    /// A message frame failed its magic number or checksum check.
    case invalidMessageFrame
    case invalidRecord(String)
    /// The peer completed its writing (empty record).
    case endOfStream
    /// The connection closed, or a record was cut short.
    case connectionClosed
    case recordLimit
    case setupTimedOut
    case identificationTimedOut
    case closed
}

// MARK: - AuthenticatedStream

/// One instance owns one TCP connection; neither direction can be moved to
/// another socket.
///
/// Port of PowerToys' `AuthenticatedStream` (App/Core/AuthenticatedStream.cs,
/// PR #52944, PowerToys >= 0.103):
///
/// 1. Both sides send a cleartext hello: `"MWB\x01"`, the channel purpose, the
///    role and 32 random bytes. The ordered pair of hellos is the salt of
///    PBKDF2-HMAC-SHA512(pairing key), which derives one AES-256-GCM key per direction.
/// 2. Record zero of each direction is empty and confirms possession of the key.
/// 3. Every record is `length (u16 BE) | ciphertext | tag`, authenticated with
///    the length as AAD and a nonce holding the per-direction sequence number.
///    An empty record after record zero is the authenticated end of the stream.
///
/// Thread-safe the way the reference is (`sendLock`, `receiveLock` and an
/// aborted flag): all mutable state sits behind one lock, never held across an
/// await. Writes keep the caller's order when they are issued in order; reads
/// must have a single consumer per direction.
final class MWBAuthenticatedStream: Sendable {

    enum Channel: UInt8 {
        /// Input and control packets (TcpPort + 1).
        case message = 0
        /// Bulk clipboard transfers (TcpPort).
        case clipboard = 1
    }

    /// `client` is the side that opened the TCP connection.
    enum Role {
        case client, server
    }

    private struct State: Sendable {
        var sendSequence: UInt32 = 0
        var receiveSequence: UInt32 = 0
        /// Decrypted bytes of the current record that were not consumed yet.
        var pending = Data()
        var pendingOffset = 0
        var readComplete = false
        var writeComplete = false
        var aborted = false
    }

    private let transport: any MWBByteTransport
    private let sendKey: SymmetricKey
    private let receiveKey: SymmetricKey
    private let state = OSAllocatedUnfairLock(initialState: State())

    private init(transport: any MWBByteTransport, sendKey: SymmetricKey, receiveKey: SymmetricKey) {
        self.transport = transport
        self.sendKey = sendKey
        self.receiveKey = receiveKey
    }

    // MARK: Open

    /// Authenticates a new connection (`AuthenticatedStream.Open`). Both endpoints
    /// call it at the same time; the side that dialed passes `role: .client`.
    static func open(
        transport: any MWBByteTransport,
        role: Role,
        channel: Channel,
        pairingKey: String
    ) async throws -> MWBAuthenticatedStream {
        guard !pairingKey.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else {
            throw MWBStreamError.invalidRecord("Pairing setup is required.")
        }

        // Incomplete setup closes the transport.
        do {
            return try await withDeadline(
                transport: transport,
                seconds: MWBConstants.streamSetupTimeout,
                timedOut: MWBStreamError.setupTimedOut
            ) {
                try await withTaskCancellationHandler {
                    try await establish(transport: transport, role: role, channel: channel, pairingKey: pairingKey)
                } onCancel: {
                    transport.close()
                }
            }
        } catch {
            transport.close()
            throw error
        }
    }

    private static func establish(
        transport: any MWBByteTransport,
        role: Role,
        channel: Channel,
        pairingKey: String
    ) async throws -> MWBAuthenticatedStream {
        // Two fresh contributions identify the session. The ordered transcript
        // also separates the wire version, channel purpose and endpoint roles.
        let localHello = makeHello(role: role, channel: channel)
        try await transport.write(localHello)
        let remoteHello = try await transportReadExact(transport, count: MWBConstants.helloLength)
        try validate(remoteHello: remoteHello, role: role, channel: channel)
        let transcript = role == .client ? localHello + remoteHello : remoteHello + localHello

        let keys = MWBCrypto.deriveSessionKeys(pairingKey: pairingKey, transcript: transcript)
        let stream = role == .client
            ? MWBAuthenticatedStream(transport: transport, sendKey: keys.clientToServer, receiveKey: keys.serverToClient)
            : MWBAuthenticatedStream(transport: transport, sendKey: keys.serverToClient, receiveKey: keys.clientToServer)

        // Record zero confirms possession of each directional key. No
        // application stream is published until the peer's tag verifies.
        try await stream.writeRecord(Data())
        guard try await stream.readRecord().isEmpty else {
            throw MWBStreamError.invalidRecord("Expected connection confirmation.")
        }

        mwbDebug(
            MWBLog.crypto,
            "[\(MWBCrypto.stamp())] [STREAM] open: role=\(role) channel=\(channel) client-hello(4)=\(hexPrefix(transcript.prefix(4))) server-hello(4)=\(hexPrefix(transcript.dropFirst(MWBConstants.helloLength).prefix(4)))"
        )
        return stream
    }

    /// `"MWB\x01" | channel | role | 32 random bytes`.
    static func makeHello(role: Role, channel: Channel, challenge: Data? = nil) -> Data {
        var hello = Data(capacity: MWBConstants.helloLength)
        hello.append(contentsOf: MWBConstants.protocolVersion)
        hello.append(channel.rawValue)
        hello.append(role == .client ? 1 : 0)

        if let challenge {
            precondition(challenge.count == MWBConstants.helloChallengeLength, "The hello challenge must be 32 bytes")
            hello.append(challenge)
        } else {
            var random = [UInt8](repeating: 0, count: MWBConstants.helloChallengeLength)
            let rc = SecRandomCopyBytes(kSecRandomDefault, random.count, &random)
            assert(rc == errSecSuccess, "SecRandomCopyBytes failed with status \(rc)")
            hello.append(contentsOf: random)
        }
        return hello
    }

    /// The peer must speak the same wire version, use the same channel and
    /// play the opposite role. Accepts any `Data`, slices included.
    static func validate(remoteHello: Data, role: Role, channel: Channel) throws {
        let header = Array(remoteHello.prefix(MWBConstants.protocolVersion.count + 2))
        guard header.starts(with: MWBConstants.protocolVersion),
              header.count == MWBConstants.protocolVersion.count + 2
        else {
            throw MWBStreamError.unsupportedProtocolVersion
        }
        guard header[MWBConstants.protocolVersion.count] == channel.rawValue,
              header[MWBConstants.protocolVersion.count + 1] == (role == .client ? 0 : 1)
        else {
            throw MWBStreamError.channelOrRoleMismatch
        }
    }

    // MARK: Write

    /// Splits the data into records of at most 16 KiB and queues them. Synchronous:
    /// each record is sealed before returning, so writes keep the caller's order.
    func send(_ plaintext: Data) throws {
        var offset = 0
        while offset < plaintext.count {
            let length = min(MWBConstants.maxRecordPayload, plaintext.count - offset)
            try transport.send(sealRecord(plaintext[offset..<offset + length]))
            offset += length
        }
    }

    /// `send(_:)`, waiting until every record has been processed.
    func write(_ plaintext: Data) async throws {
        var offset = 0
        while offset < plaintext.count {
            let length = min(MWBConstants.maxRecordPayload, plaintext.count - offset)
            try await writeRecord(plaintext[offset..<offset + length])
            offset += length
        }
    }

    /// Puts exactly one record on the wire. Only this writes an empty one:
    /// record zero and the end of the stream, as `WriteRecord` does for the reference.
    private func writeRecord(_ plaintext: Data) async throws {
        try await transport.write(sealRecord(plaintext))
    }

    /// Announces the authenticated end of the stream (`AuthenticatedStream.CompleteWriting`).
    func completeWriting() async throws {
        try await writeRecord(Data())
        state.withLock { $0.writeComplete = true }
    }

    /// PowerToys `SocketStuff.WriteMessageFrame`: embeds the magic number and
    /// checksum into a complete 32- or 64-byte frame and sends it as one record.
    func sendMessageFrame(_ packet: MWBPacket, magicNumber: UInt32) throws {
        try send(preparedFrame(packet, magicNumber: magicNumber).transmittedData)
    }

    /// `sendMessageFrame(_:magicNumber:)`, waiting until the record has been processed.
    func writeMessageFrame(_ packet: MWBPacket, magicNumber: UInt32) async throws {
        try await write(preparedFrame(packet, magicNumber: magicNumber).transmittedData)
    }

    private func preparedFrame(_ packet: MWBPacket, magicNumber: UInt32) -> MWBPacket {
        let length = packet.transmittedSize
        precondition(
            length == MWBConstants.smallPacketSize || length == MWBConstants.bigPacketSize,
            "A complete message frame is required."
        )
        var frame = packet
        frame.setMagic(magicNumber)
        _ = frame.computeChecksum()
        return frame
    }

    private func sealRecord(_ plaintext: Data) throws -> Data {
        // TCP preserves ordering. Each endpoint authenticates its next expected
        // sequence implicitly; a gap, repeat or reorder is terminal for this stream.
        let sequence = try state.withLock { state -> UInt32 in
            guard !state.aborted, !state.writeComplete else { throw MWBStreamError.closed }
            guard state.sendSequence != UInt32.max else { throw MWBStreamError.recordLimit }
            defer { state.sendSequence += 1 }
            return state.sendSequence
        }

        var wire = Data(capacity: MWBConstants.recordHeaderLength + plaintext.count + MWBConstants.gcmTagLength)
        wire.append(UInt8(truncatingIfNeeded: plaintext.count >> 8))
        wire.append(UInt8(truncatingIfNeeded: plaintext.count))

        let box: AES.GCM.SealedBox
        do {
            box = try AES.GCM.seal(plaintext, using: sendKey, nonce: try Self.nonce(sequence), authenticating: wire)
        } catch {
            abort()
            throw MWBStreamError.invalidRecord("Encryption failed: \(error)")
        }
        wire.append(box.ciphertext)
        wire.append(box.tag)
        return wire
    }

    // MARK: Read

    /// Reads exactly `count` plaintext bytes, spanning records like
    /// `Stream.ReadEx`. Throws `endOfStream` when the peer completed its
    /// writing, `connectionClosed` when it went away first.
    func readExact(_ count: Int) async throws -> Data {
        var result = Data(capacity: count)
        while result.count < count {
            if let chunk = takePending(limit: count - result.count) {
                result.append(chunk)
                continue
            }
            guard try await refill() else { throw MWBStreamError.endOfStream }
        }
        return result
    }

    /// PackageType.Invalid in PowerToys.
    private static let invalidPackageType: UInt8 = 0xFF
    /// PackageType.Error in PowerToys.
    private static let errorPackageType: UInt8 = 0xFE

    /// PowerToys `SocketStuff.ReadMessageFrame`: reads the 32-byte header and,
    /// for big packages, the second half. A header whose magic number or
    /// checksum does not verify (`ProcessReceivedDataEx`) is `Invalid` and
    /// fails the connection before any more bytes are read.
    func readMessageFrame(magicNumber: UInt32) async throws -> MWBPacket {
        let header = try await readExact(MWBConstants.smallPacketSize)

        var packet = MWBPacket(rawData: header)
        let isAuthentic = packet.validateMagic(magicNumber) && packet.validateChecksum()
        // ProcessReceivedDataEx clears the checksum and magic bytes once verified.
        packet.checksum = 0
        packet.magic0 = 0
        packet.magic1 = 0
        if !isAuthentic {
            packet.type = Self.invalidPackageType
        }
        guard packet.type != 0, packet.type != Self.invalidPackageType, packet.type != Self.errorPackageType else {
            throw MWBStreamError.invalidMessageFrame
        }

        if packet.isBig {
            let tail = try await readExact(MWBConstants.smallPacketSize)
            packet = MWBPacket(rawData: packet.rawBytes.prefix(MWBConstants.smallPacketSize) + tail)
        }
        return packet
    }

    /// PowerToys `SocketStuff.OpenMessageConnection`, identical on both
    /// endpoints: each side sends its `Handshake` identification and reads the
    /// peer's, with `CONNECT_TIMEOUT` on the receive.
    func exchangeIdentification(
        localName: String,
        localID: MachineID,
        magicNumber: UInt32
    ) async throws -> HandshakeHandler.PeerIdentity {
        guard !localName.trimmingCharacters(in: .whitespaces).isEmpty else {
            throw MWBStreamError.invalidRecord("A local machine name is required.")
        }
        guard localID != .none, localID != .all else {
            throw MWBStreamError.invalidRecord("A local machine identity is required.")
        }

        try await writeMessageFrame(
            HandshakeHandler.makeHelloPacket(machineName: localName, machineID: localID),
            magicNumber: magicNumber
        )
        let peerFrame = try await withDeadline(
            transport: transport,
            seconds: MWBConstants.identificationTimeout,
            timedOut: MWBStreamError.identificationTimedOut
        ) {
            try await readMessageFrame(magicNumber: magicNumber)
        }
        guard let peer = HandshakeHandler.identifyPeer(in: peerFrame) else {
            throw MWBStreamError.invalidRecord("The authenticated peer did not provide a valid machine identification.")
        }
        return peer
    }

    private func takePending(limit: Int) -> Data? {
        state.withLock { state in
            guard state.pendingOffset < state.pending.count else { return nil }
            let take = min(limit, state.pending.count - state.pendingOffset)
            let chunk = Data(state.pending[state.pendingOffset..<state.pendingOffset + take])
            state.pendingOffset += take
            return chunk
        }
    }

    /// Loads the next record into `pending`; false once the peer completed its writing.
    private func refill() async throws -> Bool {
        guard !isAborted else { throw MWBStreamError.closed }
        guard !state.withLock({ $0.readComplete }) else { return false }

        let record = try await readRecord()
        return state.withLock { state in
            if record.isEmpty {
                state.readComplete = true
                return false
            }
            state.pending = record
            state.pendingOffset = 0
            return true
        }
    }

    private func readRecord() async throws -> Data {
        guard !isAborted else { throw MWBStreamError.closed }

        let header = try await transportReadExact(transport, count: MWBConstants.recordHeaderLength)
        let length = Int(header.withUnsafeBytes { $0.loadUnaligned(as: UInt16.self).bigEndian })
        guard length <= MWBConstants.maxRecordPayload else {
            abort()
            throw MWBStreamError.invalidRecord("Unexpected record length.")
        }

        let body = try await transportReadExact(transport, count: length + MWBConstants.gcmTagLength)
        let sequence = try state.withLock { state -> UInt32 in
            guard !state.aborted else { throw MWBStreamError.closed }
            guard state.receiveSequence != UInt32.max else { throw MWBStreamError.recordLimit }
            defer { state.receiveSequence += 1 }
            return state.receiveSequence
        }
        do {
            let box = try AES.GCM.SealedBox(
                nonce: try Self.nonce(sequence),
                ciphertext: body.prefix(length),
                tag: body.suffix(MWBConstants.gcmTagLength)
            )
            return try AES.GCM.open(box, using: receiveKey, authenticating: header)
        } catch {
            abort()
            throw MWBStreamError.authenticationFailed
        }
    }

    // MARK: Teardown

    func close() {
        abort()
    }

    private var isAborted: Bool {
        state.withLock { $0.aborted }
    }

    private func abort() {
        // Do not touch the opposite direction: the connection owner disposes both after pending IO unwinds.
        state.withLock { $0.aborted = true }
        transport.close()
    }

    // MARK: Helpers

    /// A 12-byte nonce: zero, then the record's sequence number, big endian.
    private static func nonce(_ sequence: UInt32) throws -> AES.GCM.Nonce {
        var bytes = [UInt8](repeating: 0, count: MWBConstants.gcmNonceLength)
        for i in 0..<4 {
            bytes[MWBConstants.gcmNonceLength - 1 - i] = UInt8(truncatingIfNeeded: sequence >> (8 * i))
        }
        return try AES.GCM.Nonce(data: bytes)
    }

    private static func hexPrefix(_ bytes: Data) -> String {
        bytes.map { String(format: "%02x", $0) }.joined(separator: " ")
    }
}

/// Runs `body` under a deadline and reports `timedOut` when it fires. The
/// transport is closed the moment the deadline passes, which is what the socket
/// disposal registered by `AuthenticatedStream.Open` does, so a peer that stops
/// answering cannot leave the setup hanging.
private func withDeadline<T>(
    transport: any MWBByteTransport,
    seconds: TimeInterval,
    timedOut: Error,
    _ body: () async throws -> T
) async throws -> T {
    let expired = OSAllocatedUnfairLock(initialState: false)
    let watchdog = Task {
        do {
            try await Task.sleep(for: .seconds(seconds))
        } catch {
            return // The body finished first.
        }
        expired.withLock { $0 = true }
        transport.close()
    }
    defer { watchdog.cancel() }

    do {
        return try await body()
    } catch {
        if expired.withLock({ $0 }) {
            throw timedOut
        }
        throw error
    }
}

/// `transport.ReadExactly`: the connection must deliver `count` bytes.
private func transportReadExact(_ transport: any MWBByteTransport, count: Int) async throws -> Data {
    var buffer = Data(capacity: count)
    while buffer.count < count {
        guard let chunk = try await transport.read(maxCount: count - buffer.count), !chunk.isEmpty else {
            throw MWBStreamError.connectionClosed
        }
        buffer.append(chunk)
    }
    return buffer
}
