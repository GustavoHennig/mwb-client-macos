import AppKit
import Darwin
import Foundation
import Network
import os.log
import Security

// MARK: - ServerListener

actor ServerListener {

    // MARK: Public State

    private(set) var isListening = false
    private(set) var activeConnectionCount = 0
    private(set) var remoteMachineID: MachineID = .none

    // MARK: Configuration

    private let port: UInt16
    private let securityKey: String
    private let localMachineID: MachineID
    private let localMachineName: String
    private let screenWidth: UInt16
    private let screenHeight: UInt16
    private let settings: SettingsStore

    // MARK: Listener

    private var listener: NWListener?
    private var connectionTasks: [UInt32: Task<Void, Never>] = [:]
    private var connections: [UInt32: (connection: NWConnection, stream: MWBAuthenticatedStream)] = [:]
    private var nextPacketID: UInt32 = UInt32.random(in: 1..<0x7FFFFFFF)

    /// The magic number only depends on the security key; derive it once.
    private let magicHash: UInt32

    // MARK: Callbacks


    var onMouse: MouseCallback?
    var onKeyboard: KeyboardCallback?
    var onClipboard: ClipboardCallback?
    var onNextMachine: NextMachineCallback?
    var onControlSignal: ControlSignalCallback?

    /// Sets all callbacks in a single actor-isolated call.
    ///
    /// A packet is dispatched by whichever session receives its first copy
    /// (the dedup window is shared), so this session must expose every
    /// callback the outbound session does — a `NextMachine` that lands here
    /// would otherwise be dropped as a duplicate there.
    func setCallbacks(
        onMouse: MouseCallback?,
        onKeyboard: KeyboardCallback?,
        onClipboard: ClipboardCallback?,
        onNextMachine: NextMachineCallback? = nil,
        onControlSignal: ControlSignalCallback? = nil
    ) {
        self.onMouse = onMouse
        self.onKeyboard = onKeyboard
        self.onClipboard = onClipboard
        self.onNextMachine = onNextMachine
        self.onControlSignal = onControlSignal
    }

    // MARK: Init

    init(
        port: UInt16 = MWBConstants.inputPort,
        securityKey: String,
        machineID: MachineID,
        machineName: String = Host.current().localizedName ?? "Mac",
        screenWidth: UInt16 = UInt16(NSScreen.main?.frame.width ?? 1920),
        screenHeight: UInt16 = UInt16(NSScreen.main?.frame.height ?? 1080),
        settings: SettingsStore
    ) {
        self.port = port
        self.securityKey = securityKey
        self.localMachineID = machineID
        self.localMachineName = machineName
        self.screenWidth = screenWidth
        self.screenHeight = screenHeight
        self.settings = settings
        self.magicHash = MWBCrypto.magicNumber(for: securityKey)
    }

    // MARK: Start / Stop

    func start() async {
        guard !isListening else { return }

        guard let nwPort = NWEndpoint.Port(rawValue: port) else {
            mwbError(MWBLog.network,"ServerListener: invalid port \(self.port)")
            return
        }

        do {
            let parameters = NWParameters.tcp
            parameters.defaultProtocolStack.transportProtocol = NWProtocolTCP.Options()

            listener = try NWListener(using: parameters, on: nwPort)
        } catch {
            mwbError(MWBLog.network,"ServerListener: failed to create listener: \(error.localizedDescription)")
            return
        }

        guard let listener else { return }

        listener.stateUpdateHandler = { [weak self] newState in
            Task { [weak self] in
                await self?.handleListenerState(newState)
            }
        }

        listener.newConnectionHandler = { [weak self] connection in
            Task { [weak self] in
                await self?.handleNewConnection(connection)
            }
        }

        listener.start(queue: .global(qos: .userInitiated))
        isListening = true
        mwbInfo(MWBLog.network,"ServerListener started on port \(self.port)")
    }

    func stop() {
        mwbInfo(MWBLog.network,"ServerListener stopping")
        let tasks = connectionTasks.values
        let conns = connections.values.map { $0.0 }
        connectionTasks.removeAll()
        connections.removeAll()

        for task in tasks {
            task.cancel()
        }
        for conn in conns {
            conn.cancel()
        }

        listener?.cancel()
        listener = nil
        isListening = false
        activeConnectionCount = 0
    }

    // MARK: Listener State

    private func handleListenerState(_ state: NWListener.State) {
        switch state {
        case .ready:
            isListening = true
            mwbInfo(MWBLog.network,"ServerListener ready and listening")
        case .failed(let error):
            isListening = false
            mwbError(MWBLog.network,"ServerListener failed: \(error.localizedDescription)")
        case .cancelled:
            isListening = false
            mwbInfo(MWBLog.network,"ServerListener cancelled")
        default:
            break
        }
    }

    // MARK: New Connection

    private func handleNewConnection(_ connection: NWConnection) {
        let remoteEndpoint = connection.endpoint
        mwbInfo(MWBLog.network,"ServerListener: new connection from \(String(describing: remoteEndpoint))")
        
        Task { [weak self] in
            guard let self else { return }
            
            if await !validateEndpoint(remoteEndpoint) {
                mwbWarning(MWBLog.network,"ServerListener: connection from \(String(describing: remoteEndpoint)) rejected by security policy")
                connection.cancel()
                return
            }
            
            connection.start(queue: .global(qos: .userInitiated))

            let tempID = UInt32.random(in: 1..<UInt32.max)
            await self.addConnection(connection, taskID: tempID)
        }
    }

    private func addConnection(_ connection: NWConnection, taskID: UInt32) {
        let task = Task { [weak self] in
            guard let self else { return }
            await self.handleConnection(connection, taskID: taskID)
        }
        
        connectionTasks[taskID] = task
        activeConnectionCount += 1
    }

    private func validateEndpoint(_ endpoint: NWEndpoint) async -> Bool {
        let sameSubnetOnly = await MainActor.run { settings.sameSubnetOnly }
        let validateIP = await MainActor.run { settings.validateRemoteIP }
        guard sameSubnetOnly || validateIP else { return true }

        guard case let .hostPort(host, _) = endpoint else { return false }
        
        var remoteIPString = ""
        switch host {
        case .ipv4(let ipv4): remoteIPString = "\(ipv4)"
        case .ipv6(let ipv6): remoteIPString = "\(ipv6)"
        case .name(let name, _): remoteIPString = name
        @unknown default: return false
        }

        if sameSubnetOnly {
            if !isSameSubnet(remoteIPString) {
                mwbWarning(MWBLog.network,"ServerListener: Security rejection: \(remoteIPString) is not in the same subnet")
                return false
            }
        }

        if validateIP {
            // Reverse DNS check will be performed after handshake when we have the remote machine name
            // For now we just allow the connection to proceed to handshake
        }

        return true
    }

    private func validateReverseDNS(connection: NWConnection, expectedName: String) async -> Bool {
        guard case let .hostPort(host, _) = connection.endpoint else { return false }
        
        var ipString = ""
        switch host {
        case .ipv4(let ipv4): ipString = "\(ipv4)"
        case .ipv6(let ipv6): ipString = "\(ipv6)"
        case .name(let name, _): ipString = name
        @unknown default: return false
        }

        return await withCheckedContinuation { continuation in
            var hints = addrinfo()
            hints.ai_family = AF_UNSPEC
            hints.ai_socktype = SOCK_STREAM
            
            var res: UnsafeMutablePointer<addrinfo>?
            if getaddrinfo(ipString, nil, &hints, &res) == 0, let res = res {
                defer { freeaddrinfo(res) }
                var hostname = [CChar](repeating: 0, count: Int(NI_MAXHOST))
                if getnameinfo(res.pointee.ai_addr, res.pointee.ai_addrlen, &hostname, socklen_t(hostname.count), nil, 0, NI_NAMEREQD) == 0 {
                    let nullIdx = hostname.firstIndex(of: 0) ?? hostname.endIndex
                    let reversedName = String(decoding: hostname[..<nullIdx].map { UInt8(bitPattern: $0) }, as: UTF8.self)
                    // Match case-insensitively and ignore domain if provided
                    let remoteBaseName = expectedName.split(separator: ".")[0].lowercased()
                    let reversedBaseName = reversedName.split(separator: ".")[0].lowercased()
                    
                    if remoteBaseName == reversedBaseName {
                        continuation.resume(returning: true)
                        return
                    }
                    mwbWarning(MWBLog.network,"ServerListener: DNS mismatch: expected \(remoteBaseName), got \(reversedBaseName)")
                }
            }
            continuation.resume(returning: false)
        }
    }

    private func isSameSubnet(_ remoteIP: String) -> Bool {
        var ifaddr: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&ifaddr) == 0 else { return true } // Fallback to allow if we can't check
        defer { freeifaddrs(ifaddr) }

        let remoteParts = remoteIP.split(separator: ".")
        guard remoteParts.count == 4 else { return true } // Only IPv4 for this simple check

        var ptr = ifaddr
        while ptr != nil {
            defer { ptr = ptr?.pointee.ifa_next }
            guard let interface = ptr?.pointee else { continue }
            let flags = Int32(interface.ifa_flags)
            let addr = interface.ifa_addr.pointee

            // Check for IPv4 and skip loopback
            if addr.sa_family == UInt8(AF_INET) && (flags & IFF_LOOPBACK) == 0 && (flags & IFF_UP) != 0 {
                var hostname = [CChar](repeating: 0, count: Int(NI_MAXHOST))
                getnameinfo(interface.ifa_addr, socklen_t(interface.ifa_addr.pointee.sa_len), &hostname, socklen_t(hostname.count), nil, 0, NI_NUMERICHOST)
                let nullIdx = hostname.firstIndex(of: 0) ?? hostname.endIndex
                let localIP = String(decoding: hostname[..<nullIdx].map { UInt8(bitPattern: $0) }, as: UTF8.self)
                let localParts = localIP.split(separator: ".")
                
                if localParts.count == 4 {
                    // Windows MWB style: first two octets must match
                    if localParts[0] == remoteParts[0] && localParts[1] == remoteParts[1] {
                        return true
                    }
                }
            }
        }
        return false
    }

    // MARK: Per-Connection Lifecycle

    private func handleConnection(_ connection: NWConnection, taskID: UInt32) async {
        defer {
            connection.cancel()
            mwbInfo(MWBLog.network,"ServerListener: connection closed")
            Task { [weak self] in
                await self?.connectionDidClose(taskID: taskID)
            }
        }

        // Phase 1: Authenticate the stream and identify the peer. The server side of
        // AuthenticatedStream.Open + OpenMessageConnection is the same exchange the
        // client runs (NetworkManager.runConnectionSequence); only the role differs.
        let stream: MWBAuthenticatedStream
        let peer: HandshakeHandler.PeerIdentity
        do {
            stream = try await MWBAuthenticatedStream.open(
                transport: connection,
                role: .server,
                channel: .message,
                pairingKey: securityKey
            )
            peer = try await stream.exchangeIdentification(
                localName: localMachineName,
                localID: localMachineID,
                magicNumber: magicHash
            )
        } catch let error as MWBStreamError {
            switch error {
            case .unsupportedProtocolVersion:
                mwbError(MWBLog.network,"ServerListener: connection from \(String(describing: connection.endpoint)) does not speak the PowerToys 0.103+ protocol")
            case .authenticationFailed:
                mwbError(MWBLog.network,"ServerListener: peer authentication failed. Check that the security keys match.")
            default:
                mwbError(MWBLog.network,"ServerListener: connection setup failed: \(error)")
            }
            return
        } catch is CancellationError {
            return
        } catch {
            mwbError(MWBLog.network,"ServerListener: connection setup failed: \(error.localizedDescription)")
            return
        }

        let validateIP = await MainActor.run { settings.validateRemoteIP }
        if validateIP, await !validateReverseDNS(connection: connection, expectedName: peer.machineName) {
            mwbWarning(MWBLog.network,"ServerListener: Reverse DNS validation failed for \(peer.machineName)")
            return
        }

        // PowerToys drops a socket that leads back to itself.
        if peer.machineName.caseInsensitiveCompare(localMachineName) == .orderedSame {
            mwbWarning(MWBLog.network,"ServerListener: peer '\(peer.machineName)' has this Mac's own name, dropping the connection")
            return
        }

        remoteMachineID = peer.machineID
        mwbInfo(MWBLog.network,"ServerListener: authenticated \(peer.machineName) (ID \(peer.machineID)), connection trusted")
        connections[taskID] = (connection, stream)

        // Common.SendHeartBeat(initial: true): both sides announce themselves on
        // the fresh connection.
        var heartbeat = HandshakeHandler.makeIdentityPacket(
            machineName: localMachineName,
            screenWidth: screenWidth,
            screenHeight: screenHeight,
            machineID: localMachineID
        )
        heartbeat.type = PackageType.heartbeat.rawValue
        heartbeat.id = nextPacketID
        nextPacketID &+= 1
        do {
            try await stream.writeMessageFrame(heartbeat, magicNumber: magicHash)
        } catch {
            mwbError(MWBLog.network,"ServerListener: initial heartbeat failed: \(error)")
            return
        }

        // Phase 2: Receive pump
        mwbInfo(MWBLog.network,"ServerListener: entering receive pump")
        await receivePump(stream)
    }

    private func connectionDidClose(taskID: UInt32) {
        activeConnectionCount = max(0, activeConnectionCount - 1)
        connectionTasks.removeValue(forKey: taskID)
        connections.removeValue(forKey: taskID)
    }

    // MARK: Receive Pump

    /// Main loop: read frames, dispatch. Handles the heartbeat echo and drag-drop requests.
    private func receivePump(_ stream: MWBAuthenticatedStream) async {
        while !Task.isCancelled {
            let packet: MWBPacket
            do {
                packet = try await stream.readMessageFrame(magicNumber: magicHash)
            } catch is CancellationError {
                break
            } catch let error as MWBStreamError {
                mwbError(MWBLog.network,"ServerListener receive pump: connection ended (\(error))")
                break
            } catch {
                mwbError(MWBLog.network,"ServerListener receive pump error: \(error.localizedDescription)")
                break
            }

            // Handle the heartbeat echo and drag-drop requests inline; dispatch everything else
            if await handleSpecialPacket(packet, stream: stream) {
                continue
            }

            dispatchPacket(packet)
        }
    }

    // MARK: Special Packet Handling

    /// Returns true if the packet was handled as a special case (protocol violation or heartbeat echo).
    private func handleSpecialPacket(_ packet: MWBPacket, stream: MWBAuthenticatedStream) async -> Bool {
        guard let type = packet.packageType else { return false }

        switch type {
        case .handshake, .handshakeAck:
            // PowerToys: "Unexpected data on an identified authenticated connection." The
            // identification happens exactly once per connection, right after it opens.
            mwbError(MWBLog.network,"ServerListener: unexpected \(type) after identification, closing the connection")
            stream.close()

        case .heartbeat, .heartbeatEx, .heartbeatExL2, .heartbeatExL3:
            // Key agreement protocol: respond with the appropriate next level
            respondToHeartbeat(packet, stream: stream, machineID: localMachineID)

        case .awake:
            // Prevent display sleep as requested by remote activity
            await PowerManager.shared.poke()
            // Respond as if it were a standard heartbeat for protocol flow
            respondToHeartbeat(packet, stream: stream, machineID: localMachineID)

        case .explorerDragDrop:
            Task { @MainActor in
                DragDropManager.shared.handleExplorerDragDropRequest()
            }

        case .clipboardDragDrop:
            Task { @MainActor in
                DragDropManager.shared.handleRemoteDragAnnounced()
            }

        default:
            return false
        }
        return true
    }

    // MARK: Heartbeat Response

    /// Respond to heartbeat types according to the key agreement protocol:
    /// - heartbeat (20): echo as heartbeatExL2 (52) for compatibility
    /// - heartbeatEx (51): respond with heartbeatExL2 (52)
    /// - heartbeatExL2 (52): respond with heartbeatExL3 (53)
    /// - heartbeatExL3 (53): key agreement complete, no response needed
    private func respondToHeartbeat(
        _ packet: MWBPacket,
        stream: MWBAuthenticatedStream,
        machineID: MachineID
    ) {
        guard let type = packet.packageType else { return }

        let responseType: PackageType
        switch type {
        case .heartbeat, .heartbeatEx:
            responseType = .heartbeatExL2
            mwbInfo(MWBLog.network,"ServerListener: received heartbeat type \(type.rawValue), sending heartbeatExL2")
        case .heartbeatExL2:
            responseType = .heartbeatExL3
            mwbInfo(MWBLog.network,"ServerListener: received heartbeatExL2, sending heartbeatExL3")
        case .heartbeatExL3:
            mwbInfo(MWBLog.network,"ServerListener: received heartbeatExL3, key agreement complete")
            return
        default:
            return
        }

        var response = MWBPacket()
        response.type = responseType.rawValue
        response.id = packet.id
        response.src = machineID
        response.des = packet.src
        response.data = packet.data

        do {
            try stream.sendMessageFrame(response, magicNumber: magicHash)
        } catch {
            mwbError(MWBLog.network,"ServerListener: heartbeat response failed: \(error)")
        }
    }

    // MARK: Packet Dispatch

    /// Dispatch regular (non-special) packets to registered callbacks.
    private func dispatchPacket(_ packet: MWBPacket) {
        guard let type = packet.packageType else { return }

        // Dedup per PowerToys Receiver.cs. Shared across all sessions: the peer
        // sends input on every socket it has to us, so the same packet arrives
        // here and via the outbound NetworkManager session at the same time.
        if !PackageDeduplicator.exemptFromDedup.contains(type),
           !PackageDeduplicator.shared.accept(
                packet.id, src: packet.src, isInput: PackageDeduplicator.carriesInput(type))
        {
            mwbDebug(MWBLog.network, "ServerListener dedup: dropping duplicate packet id=\(packet.id)")
            return
        }

        switch type {
        case .mouse:
            let mouseData = MouseData(from: packet)
            onMouse?(mouseData)

        case .keyboard:
            let keyData = KeyboardData(from: packet)
            onKeyboard?(keyData)

        case .nextMachine:
            let mouseData = MouseData(from: packet)
            let targetMachineID = MachineID(rawValue: UInt32(bitPattern: mouseData.wheelDelta))
            onNextMachine?(targetMachineID, mouseData.x, mouseData.y)

        // Control hand-off: the coordinator releases remote-held keys here.
        case .hideMouse:
            onControlSignal?(.remoteLeft)

        case .machineSwitched:
            onControlSignal?(.remoteTookOver)

        case .matrix:
            let nameBytes = packet.data[16..<48]
            guard let name = String(data: Data(nameBytes), encoding: .ascii)?.trimmingCharacters(in: .whitespaces) else { break }
            
            MachinePool.shared.updateMachineMatrix(packetType: packet.type, src: packet.src, machineName: name)
            
            if packet.src.rawValue == 4 {
                // Packet 4 is the final packet. Flags were handled in updateMachineMatrix.
                let matrixCircle = MachinePool.shared.matrixCircle
                let matrixOneRow = MachinePool.shared.matrixOneRow
                let newMatrixStr = MachinePool.shared.machineMatrix.joined(separator: ",")
                
                Task {
                    await MainActor.run {
                        settings.machineMatrixString = newMatrixStr
                        settings.matrixCircle = matrixCircle
                        settings.matrixOneRow = matrixOneRow
                    }
                    mwbInfo(MWBLog.network,"ServerListener: Committed new matrix from remote: \(newMatrixStr)")
                }
            }

        case .clipboard, .clipboardText, .clipboardImage, .clipboardDataEnd,
             .clipboardAsk, .clipboardPush, .clipboardDragDrop, .clipboardDragDropEnd:
            onClipboard?(packet)

        case .byeBye:
            mwbInfo(MWBLog.network,"Received ByeBye packet, disconnecting")
            // ServerListener doesn't maintain state, just log it

        case .hi:
            mwbInfo(MWBLog.network,"Received Hi packet")

        default:
            break
        }
    }

    /// Sends a ByeBye packet to all active inbound connections.
    func sendByeBye() async {
        let activeStreams = connections.values.map(\.stream)

        for stream in activeStreams {
            var packet = MWBPacket()
            packet.type = PackageType.byeBye.rawValue
            packet.src = localMachineID
            packet.des = MWBConstants.broadcastDestination
            packet.id = nextPacketID
            nextPacketID &+= 1

            let nameData = HandshakeHandler.encodeMachineName(localMachineName)
            var fullData = packet.data
            fullData.replaceSubrange(16..<48, with: nameData)
            packet.data = fullData

            // Wait for the record to be on the wire: the process may exit right after.
            do {
                try await stream.writeMessageFrame(packet, magicNumber: magicHash)
            } catch {
                mwbError(MWBLog.network,"ServerListener: ByeBye send failed: \(error.localizedDescription)")
            }
        }
    }
}
