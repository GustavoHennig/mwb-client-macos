import AppKit
import Foundation
import Network
import os.log
import Security

// MARK: - Connection State

enum ConnectionState: Sendable, Equatable {
    case disconnected
    case connecting
    case handshaking
    case connected
    case reconnecting
}

// MARK: - Connection Error Type

/// Categorizes why a connection attempt failed, used for UI error messages.
enum ConnectionFailureReason: Sendable, Equatable {
    case none
    case connectionRefused
    case timeout
    case handshakeFailed
    /// The peer does not speak the PowerToys >= 0.103 wire protocol.
    case protocolMismatch
    case hostUnreachable
    case cancelled
    case unknown(String)
}

// MARK: - NetworkManager

actor NetworkManager {

    /// Toggle to enable verbose logging of every connection step.
    /// Set to true for debugging, false for release.

    // MARK: Public State

    private(set) var state: ConnectionState = .disconnected {
        didSet {
            mwbDebug(MWBLog.network, "Connection state: \(String(describing: oldValue)) -> \(String(describing: self.state))")
        }
    }
    private(set) var machineID: MachineID = .none
    private(set) var connectedMachineName: String = ""
    /// The machine ID the peer announced in its identification frame.
    private(set) var peerMachineID: MachineID = .none
    private(set) var magicHash: UInt32 = 0

    /// The reason the last connection attempt failed. Reset on successful connection.
    private(set) var failureReason: ConnectionFailureReason = .none

    // MARK: Configuration

    private let host: String
    private let port: UInt16
    private let securityKey: String
    private let localMachineName: String
    private let screenWidth: UInt16
    private let screenHeight: UInt16

    // MARK: Protocol State

    /// The AES-GCM record layer of the current connection (PowerToys >= 0.103).
    private var stream: MWBAuthenticatedStream?

    // MARK: Connection

    private var connection: NWConnection?
    private var receiveTask: Task<Void, Never>?
    private var reconnectTask: Task<Void, Never>?
    private var heartbeatMonitorTask: Task<Void, Never>?
    private var intentionalDisconnect = false
    private var nextPacketID: UInt32 = UInt32.random(in: 1..<0x7FFFFFFF)

    // MARK: Heartbeat Timeout Tracking

    private var lastHeartbeatReceived: ContinuousClock.Instant = .now

    // MARK: State Stream

    private var stateContinuation: AsyncStream<ConnectionState>.Continuation?

    /// Stream of connection state changes. Consumers can iterate with `for await`.
    private let _stateStream = AsyncStream<ConnectionState>.makeStream()

    var stateStream: AsyncStream<ConnectionState> {
        _stateStream.stream
    }

    // MARK: Callbacks

    var onMouse: MouseCallback?
    var onKeyboard: KeyboardCallback?
    var onClipboard: ClipboardCallback?
    var onNextMachine: NextMachineCallback?
    var onMatrixUpdate: (@Sendable ([String], Bool, Bool) -> Void)?
    var onControlSignal: ControlSignalCallback?

    /// Sets all callbacks in a single actor-isolated call.
    func setCallbacks(
        onMouse: MouseCallback?,
        onKeyboard: KeyboardCallback?,
        onClipboard: ClipboardCallback? = nil,
        onNextMachine: NextMachineCallback? = nil,
        onMatrixUpdate: (@Sendable ([String], Bool, Bool) -> Void)? = nil,
        onControlSignal: ControlSignalCallback? = nil
    ) {
        self.onMouse = onMouse
        self.onKeyboard = onKeyboard
        self.onClipboard = onClipboard
        self.onNextMachine = onNextMachine
        self.onMatrixUpdate = onMatrixUpdate
        self.onControlSignal = onControlSignal
    }

    // MARK: Init

    init(
        host: String,
        port: UInt16 = MWBConstants.inputPort,
        securityKey: String,
        machineID: MachineID,
        machineName: String = Host.current().localizedName ?? "Mac",
        screenWidth: UInt16 = UInt16(NSScreen.main?.frame.width ?? 1920),
        screenHeight: UInt16 = UInt16(NSScreen.main?.frame.height ?? 1080)
    ) {
        self.host = host
        self.port = port
        self.securityKey = securityKey
        self.machineID = machineID
        self.localMachineName = machineName
        self.screenWidth = screenWidth
        self.screenHeight = screenHeight
        self.magicHash = MWBCrypto.magicNumber(for: securityKey)
        self.stateContinuation = _stateStream.continuation
    }

    /// Updates the connection state and yields the new state to all stream consumers.
    private func updateState(_ newState: ConnectionState) {
        state = newState
        stateContinuation?.yield(newState)
    }

    // Note: deinit cannot call actor-isolated methods.
    // Callers must call disconnect() before releasing the actor.

    // MARK: Connect / Disconnect

    func connect() {
        guard state == .disconnected || state == .reconnecting else { return }

        intentionalDisconnect = false
        mwbDebug(MWBLog.network, "Connecting to \(self.host):\(self.port)")
        failureReason = .none
        updateState(.connecting)

        let endpointHost = NWEndpoint.Host(host)
        guard let endpointPort = NWEndpoint.Port(rawValue: port) else { return }

        let tcpOptions = NWProtocolTCP.Options()
        tcpOptions.noDelay = true
        let params = NWParameters(tls: nil, tcp: tcpOptions)

        connection = NWConnection(host: endpointHost, port: endpointPort, using: params)

        guard let conn = connection else { return }

        conn.start(queue: .global(qos: .userInitiated))

        startReceiveLoop()
    }

    func disconnect() {
        mwbDebug(MWBLog.network, "Disconnecting")
        intentionalDisconnect = true
        failureReason = .none
        reconnectTask?.cancel()
        reconnectTask = nil
        heartbeatMonitorTask?.cancel()
        heartbeatMonitorTask = nil
        receiveTask?.cancel()
        receiveTask = nil
        stream = nil
        connection?.cancel()
        connection = nil
        updateState(.disconnected)
    }

    /// Sends a ByeBye packet (type 4) to the remote machine to gracefully announce disconnection.
    func sendByeBye() async {
        guard state == .connected else { return }
        
        var packet = MWBPacket()
        packet.type = PackageType.byeBye.rawValue
        packet.src = machineID
        packet.des = MWBConstants.broadcastDestination
        
        let nameData = HandshakeHandler.encodeMachineName(localMachineName)
        var fullData = packet.data
        fullData.replaceSubrange(16..<48, with: nameData)
        packet.data = fullData
        
        // We wait for the record to be on the wire because the process may exit right after.
        if let stream {
            packet.id = nextPacketID
            nextPacketID &+= 1
            do {
                try await stream.writeMessageFrame(packet, magicNumber: magicHash)
            } catch {
                mwbError(MWBLog.network, "ByeBye send failed: \(error.localizedDescription)")
            }
        }
    }

    // MARK: Send

    func sendPacket(_ packet: MWBPacket) {
        guard let stream, state == .connected else { return }

        var frame = packet
        frame.id = nextPacketID
        nextPacketID &+= 1

        do {
            try stream.sendMessageFrame(frame, magicNumber: magicHash)
        } catch {
            mwbError(MWBLog.network, "Send failed: \(error)")
        }
    }

    // MARK: Internal - Receive Loop

    private func startReceiveLoop() {
        receiveTask?.cancel()
        receiveTask = Task { [weak self] in
            guard let self else { return }
            await self.runConnectionSequence()
        }
    }

    private func runConnectionSequence() async {
        guard let conn = connection else {
            mwbError(MWBLog.network, "No connection available")
            updateState(.disconnected)
            return
        }

        // Wait for TCP connection to establish
        do {
            mwbInfo(MWBLog.network, "Waiting for connection establish")
            try await waitForConnection(conn)
        } catch let error as NWError {
            classifyAndLogConnectionError(error)
            scheduleReconnect(reason: classifyNWError(error))
            return
        } catch is NetworkError {
            mwbDebug(MWBLog.network, "Connection cancelled during wait")
            updateState(.disconnected)
            return
        } catch {
            mwbError(MWBLog.network, "Connection wait failed: \(error.localizedDescription)")
            scheduleReconnect(reason: .unknown(error.localizedDescription))
            return
        }

        // Phase 1: Authenticate the stream and identify the peer (AuthenticatedStream.Open
        // followed by SocketStuff.OpenMessageConnection, both symmetric on the wire).
        updateState(.handshaking)
        let stream: MWBAuthenticatedStream
        do {
            stream = try await MWBAuthenticatedStream.open(
                transport: conn,
                role: .client,
                channel: .message,
                pairingKey: securityKey
            )
            let peer = try await stream.exchangeIdentification(
                localName: localMachineName,
                localID: machineID,
                magicNumber: magicHash
            )
            connectedMachineName = peer.machineName
            peerMachineID = peer.machineID
        } catch is CancellationError {
            mwbDebug(MWBLog.network, "Handshake cancelled")
            updateState(.disconnected)
            return
        } catch let error as MWBStreamError {
            failHandshake(error)
            return
        } catch let error as NWError {
            mwbError(MWBLog.network, "Handshake failed (NWError): \(error)")
            disconnectDueToError(.handshakeFailed)
            return
        } catch {
            mwbError(MWBLog.network, "Handshake failed (unknown): \(type(of: error)) - \(error)")
            disconnectDueToError(.handshakeFailed)
            return
        }
        self.stream = stream

        // PowerToys drops a socket that leads back to itself.
        if connectedMachineName.caseInsensitiveCompare(localMachineName) == .orderedSame {
            mwbError(MWBLog.network, "The peer '\(connectedMachineName)' has this Mac's own name; check the configured host")
            disconnectDueToError(.unknown("The configured host is this Mac itself"))
            return
        }

        // Phase 2: Connected - enter receive pump
        failureReason = .none
        lastHeartbeatReceived = .now
        updateState(.connected)
        mwbInfo(MWBLog.network, "Connected to \(self.connectedMachineName) (ID \(self.peerMachineID)) as machine \(self.machineID)")
        startHeartbeatMonitor()

        await receivePump(stream)
    }

    /// Maps a setup failure to the reason the UI explains, the way
    /// `SocketStuff.RunTcpConnection` tells a protocol mismatch from a wrong key.
    private func failHandshake(_ error: MWBStreamError) {
        switch error {
        case .unsupportedProtocolVersion:
            mwbError(MWBLog.network, "The peer at \(self.host):\(self.port) does not speak the PowerToys 0.103+ protocol")
            disconnectDueToError(.protocolMismatch)
        case .authenticationFailed:
            mwbError(MWBLog.network, "Peer authentication failed. Check that the security keys match.")
            disconnectDueToError(.handshakeFailed)
        case .setupTimedOut, .identificationTimedOut:
            mwbError(MWBLog.network, "Handshake timed out")
            disconnectDueToError(.timeout)
        default:
            mwbError(MWBLog.network, "Handshake failed: \(error)")
            disconnectDueToError(.handshakeFailed)
        }
    }

    private func waitForConnection(_ conn: NWConnection) async throws {
        try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Void, Error>) in
            let flag = ResumeOnce()
            conn.stateUpdateHandler = { newState in
                guard !flag.fired else { return }
                switch newState {
                case .ready:
                    flag.fired = true
                    continuation.resume()
                case .failed(let error):
                    flag.fired = true
                    continuation.resume(throwing: error)
                case .waiting(let error) where error == .posix(.ECONNREFUSED):
                    // Nothing listens at the endpoint. NWConnection would sit in .waiting
                    // and keep retrying silently; report it so the reconnect and its
                    // message kick in, like the reference does for WSAECONNREFUSED.
                    flag.fired = true
                    continuation.resume(throwing: error)
                case .cancelled:
                    flag.fired = true
                    continuation.resume(throwing: NetworkError.connectionCancelled)
                default:
                    break
                }
            }
        }
    }

    // MARK: Receive Pump

    /// MainTCPRoutine's receive loop. Every failure is terminal for the stream:
    /// a bad tag, an altered frame or a repeated record already retired it.
    private func receivePump(_ stream: MWBAuthenticatedStream) async {
        while !Task.isCancelled {
            let packet: MWBPacket
            do {
                packet = try await stream.readMessageFrame(magicNumber: magicHash)
            } catch is CancellationError {
                break
            } catch let error as MWBStreamError {
                mwbError(MWBLog.network, "Receive pump: connection ended (\(error))")
                break
            } catch {
                mwbError(MWBLog.network, "Receive pump error: \(error.localizedDescription)")
                break
            }

            // PowerToys: "Unexpected data on an identified authenticated connection."
            if packet.packageType == .handshake || packet.packageType == .handshakeAck {
                mwbError(MWBLog.network, "Receive pump: unexpected type \(packet.type) after identification, closing the connection")
                break
            }

            mwbDebug(MWBLog.network, "Receive pump: got packet type=\(packet.type) src=\(packet.src) des=\(packet.des)")
            dispatchPacket(packet)
        }

        // If we exit the pump while still "connected", schedule reconnect
        if state == .connected {
            mwbDebug(MWBLog.network, "Receive pump exited while connected, scheduling reconnect")
            scheduleReconnect(reason: .unknown("Connection lost"))
        }
    }

    // MARK: Packet Dispatch

    private func dispatchPacket(_ packet: MWBPacket) {
        guard let type = packet.packageType else { return }

        // Dedup per PowerToys Receiver.cs. Shared across all sessions: the same
        // packet arrives through the outbound socket and the peer's inbound
        // socket at the same time.
        if !PackageDeduplicator.exemptFromDedup.contains(type),
           !PackageDeduplicator.shared.accept(
                packet.id, src: packet.src, isInput: PackageDeduplicator.carriesInput(type))
        {
            mwbDebug(MWBLog.network, "Dedup: dropping duplicate packet id=\(packet.id)")
            return
        }

        // Track heartbeat timestamp for timeout monitoring
        let heartbeatTypes: Set<PackageType> = [.heartbeat, .heartbeatEx, .heartbeatExL2, .heartbeatExL3]
        if heartbeatTypes.contains(type) {
            lastHeartbeatReceived = .now
        }

        switch type {
        case .mouse:
            let mouseData = MouseData(from: packet)
            onMouse?(mouseData)

        case .nextMachine:
            let mouseData = MouseData(from: packet)
            let targetMachineID = MachineID(rawValue: UInt32(bitPattern: mouseData.wheelDelta))
            mwbDebug(MWBLog.network, "Received NextMachine: target=\(targetMachineID.rawValue), pos=(\(mouseData.x),\(mouseData.y))")
            onNextMachine?(targetMachineID, mouseData.x, mouseData.y)

        case .keyboard:
            let keyData = KeyboardData(from: packet)
            onKeyboard?(keyData)

        // Control hand-off: the coordinator releases remote-held keys here.
        case .hideMouse:
            onControlSignal?(.remoteLeft)

        case .machineSwitched:
            onControlSignal?(.remoteTookOver)

        case .heartbeatEx:
            // Remote generated a new key - acknowledge with Heartbeat_ex_l2
            let nameBytes = packet.data[16..<48]
            if let name = String(data: Data(nameBytes), encoding: .ascii) {
                connectedMachineName = name.trimmingCharacters(in: .whitespaces)
            }
            mwbDebug(MWBLog.network, "Received Heartbeat_ex from remote, sending Heartbeat_ex_l2")
            var l2 = MWBPacket()
            l2.type = PackageType.heartbeatExL2.rawValue
            l2.id = packet.id
            l2.src = machineID
            l2.des = packet.src
            l2.data = packet.data
            l2.setMagic(magicHash)
            _ = l2.computeChecksum()
            sendPacket(l2)

        case .matrix:
             mwbDebug(MWBLog.network, "Processing matrix packet: src=\(packet.src.rawValue), name=\(packet.machineName)")
            MachinePool.shared.updateMachineMatrix(packetType: packet.type, src: packet.src, machineName: packet.machineName)
            
            if packet.src.rawValue == 4 {
                // Packet 4 is the final packet. Flags were handled in updateMachineMatrix.
                let matrix = MachinePool.shared.machineMatrix
                let matrixCircle = MachinePool.shared.matrixCircle
                let matrixOneRow = MachinePool.shared.matrixOneRow
                
                mwbDebug(MWBLog.network, "Matrix complete: \(matrix), circle=\(matrixCircle), oneRow=\(matrixOneRow)")
                
                if let callback = onMatrixUpdate {
                    mwbDebug(MWBLog.network, "Triggering onMatrixUpdate callback")
                    callback(matrix, matrixOneRow, matrixCircle)
                }
                
                mwbDebug(MWBLog.network, "Received complete matrix update: \(matrix), oneRow: \(matrixOneRow), circle: \(matrixCircle)")
            }

        case .clipboard, .clipboardText, .clipboardImage, .clipboardDataEnd,
             .clipboardAsk, .clipboardPush, .clipboardDragDrop, .clipboardDragDropEnd:
            onClipboard?(packet)

        case .heartbeat:
            // Update remote machine name from heartbeat payload
            connectedMachineName = packet.machineName
            break

        case .heartbeatExL2:
            // Remote acknowledged our key generation - send confirmation with Heartbeat_ex_l3
            mwbDebug(MWBLog.network, "Received Heartbeat_ex_l2 from remote, sending Heartbeat_ex_l3")
            var l3 = MWBPacket()
            l3.type = PackageType.heartbeatExL3.rawValue
            l3.id = packet.id
            l3.src = machineID
            l3.des = packet.src
            l3.data = packet.data
            l3.setMagic(magicHash)
            _ = l3.computeChecksum()
            sendPacket(l3)

        case .heartbeatExL3:
            // Key agreement complete
            mwbDebug(MWBLog.network, "Key agreement complete with remote machine")

        case .byeBye:
            mwbDebug(MWBLog.network, "Received ByeBye packet from remote, disconnecting")
            updateState(.disconnected)

        case .hi:
            mwbDebug(MWBLog.network, "Received Hi packet from remote")

        default:
            break
        }
    }

    // MARK: Heartbeat Timeout Monitor

    private func startHeartbeatMonitor() {
        heartbeatMonitorTask?.cancel()
        heartbeatMonitorTask = Task { [weak self] in
            while !Task.isCancelled {
                do {
                    try await Task.sleep(nanoseconds: MWBConstants.heartbeatCheckInterval)
                } catch {
                    return // Cancelled
                }
                guard !Task.isCancelled, let self else { return }
                let timeout = await self.checkHeartbeatTimeout()
                if timeout {
                    return
                }
            }
        }
    }

    private func checkHeartbeatTimeout() -> Bool {
        let elapsed = ContinuousClock.Instant.now - lastHeartbeatReceived
        if elapsed > .seconds(MWBConstants.heartbeatTimeout) {
            mwbWarning(MWBLog.network, "Heartbeat timeout: no heartbeat received for >\(MWBConstants.heartbeatTimeout)s, disconnecting")
            scheduleReconnect(reason: .timeout)
            return true
        }
        return false
    }

    private func stopHeartbeatMonitor() {
        heartbeatMonitorTask?.cancel()
        heartbeatMonitorTask = nil
    }

    // MARK: Reconnect

    private func disconnectDueToError(_ reason: ConnectionFailureReason) {
        guard !intentionalDisconnect else { return }
        updateState(.disconnected)
        failureReason = reason
        stream = nil
        connection?.cancel()
        connection = nil
        stopHeartbeatMonitor()
        mwbDebug(MWBLog.network, "Disconnected due to error: \(String(describing: reason)), manual reconnect required")
    }

    private func scheduleReconnect(reason: ConnectionFailureReason = .unknown("Unknown")) {
        guard !intentionalDisconnect else {
            mwbDebug(MWBLog.network, "Skipping reconnect: intentional disconnect")
            updateState(.disconnected)
            return
        }
        updateState(.reconnecting)
        failureReason = reason
        stream = nil
        stopHeartbeatMonitor()
        mwbDebug(MWBLog.network, "Scheduling reconnect in \(MWBConstants.reconnectDelay)s, reason: \(String(describing: reason))")

        connection?.cancel()
        connection = nil

        reconnectTask?.cancel()
        reconnectTask = Task { [weak self] in
            guard let self else { return }
            do {
                try await Task.sleep(nanoseconds: UInt64(MWBConstants.reconnectDelay * 1_000_000_000))
            } catch {
                return // Cancelled
            }
            guard !Task.isCancelled else { return }
            await self.connect()
        }
    }

    // MARK: Error Classification

    /// Logs a detailed message for the given NWError.
    private func classifyAndLogConnectionError(_ error: NWError) {
        switch error {
        case .posix(.ECONNREFUSED):
            mwbError(MWBLog.network, "Connection refused (ECONNREFUSED) to \(self.host):\(self.port)")
        case .posix(.ETIMEDOUT):
            mwbError(MWBLog.network, "Connection timed out (ETIMEDOUT) to \(self.host):\(self.port)")
        case .posix(.EHOSTUNREACH):
            mwbError(MWBLog.network, "Host unreachable (EHOSTUNREACH): \(self.host)")
        case .posix(.ENETUNREACH):
            mwbError(MWBLog.network, "Network unreachable (ENETUNREACH)")
        case .posix(let code):
            mwbError(MWBLog.network, "Connection failed (POSIX \(code.rawValue)): \(error.localizedDescription)")
        case .tls:
            mwbError(MWBLog.network, "TLS error: \(error.localizedDescription)")
        case .dns:
            mwbError(MWBLog.network, "DNS error: \(error.localizedDescription)")
        case .wifiAware:
            mwbError(MWBLog.network, "WiFi Aware error: \(error.localizedDescription)")
        @unknown default:
            mwbError(MWBLog.network, "Unknown connection error: \(error.localizedDescription)")
        }
    }

    /// Maps an NWError to a ConnectionFailureReason for UI display.
    private func classifyNWError(_ error: NWError) -> ConnectionFailureReason {
        switch error {
        case .posix(.ECONNREFUSED):
            return .connectionRefused
        case .posix(.ETIMEDOUT):
            return .timeout
        case .posix(.EHOSTUNREACH), .posix(.ENETUNREACH):
            return .hostUnreachable
        case .posix(.ECANCELED):
            return .cancelled
        case .posix:
            return .unknown(error.localizedDescription)
        case .dns:
            return .hostUnreachable
        default:
            return .unknown(error.localizedDescription)
        }
    }

    // MARK: OS Sleep / Wake

    // handleSleep and handleWake are now managed by AppCoordinator

    // MARK: Configuration Updates

    func updateHost(_ newHost: String) {
        // Host is immutable per connection lifecycle; call disconnect + connect to change.
    }
}

// MARK: - Network Errors

enum NetworkError: Error, Sendable {
    case connectionCancelled
}
