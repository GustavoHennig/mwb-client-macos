import AppKit
import Foundation
import Observation
import os.log

// MARK: - AppCoordinator

@MainActor
@Observable
final class AppCoordinator {

    // MARK: - Published State (observed by SwiftUI views)

    /// Current connection state to the Windows machine.
    private(set) var connectionState: ConnectionState = .disconnected

    /// Name of the connected Windows machine (received via heartbeatEx).
    private(set) var windowsMachineName: String = ""

    /// Local machine name shown to the remote machine.
    var localMachineName: String {
        settings.machineName
    }

    /// Whether input forwarding (cursor crossing) is enabled.
    private(set) var isSharingEnabled: Bool = false

    /// Whether the Accessibility permission has been granted.
    var accessibilityGranted: Bool {
        InputCapture.hasAccessibilityPermission()
    }

    /// Human-readable error message for the current failure state, if any.
    /// Observed by UI to display error banners. Set to nil on successful connection.
    private(set) var errorMessage: String?

    var canConnect: Bool {
        !settings.windowsIP.isEmpty && !settings.securityKey.isEmpty
    }

    // MARK: - Subsystem References

    private let settings: SettingsStore

    private var networkManager: NetworkManager?
    private var serverListener: ServerListener?
    private var heartbeatService: HeartbeatService?
    private var clipboardManager: ClipboardManager?

    private let inputCapture = InputCapture()
    private let inputInjection: InputInjection
    private let edgeDetector = EdgeDetector()

    // MARK: - Crossing State

    /// Whether the cursor is currently on the remote machine.
    private var isCrossingActive = false

    /// Whether the remote machine is currently driving this one (its input
    /// packets are arriving). Its transition to true is where keyboard state
    /// left behind by an earlier session would show up.
    private var remoteIsActive = false

    /// Periodic check that releases keys stuck without a transition (see
    /// ``checkStuckKeys()``).
    private var keyWatchdogTask: Task<Void, Never>?

    /// The machine ID assigned by the Windows machine during handshake.
    private var localMachineID: MachineID = .none

    // MARK: - Reconnection Tracking

    /// Tracks whether we have completed the first connection and subsystem startup.
    /// The state observer skips `restartSubsystems()` while this is true, because
    /// `startServicesAfterConnection()` already handles the initial startup.
    /// Set to false after the first `.connected` emission is processed.
    private var isInitialConnection = true

    // MARK: - State Observation

    private var statePollTask: Task<Void, Never>?
    private var connectTask: Task<Void, Never>?

    // MARK: - Init

    init(settings: SettingsStore) {
        self.settings = settings
        // The release logic asks the capture tap what the user is physically
        // holding: keyState cannot tell that from an injected key.
        inputInjection = InputInjection { [inputCapture] in inputCapture.isPhysicallyHeld($0) }
        MachinePool.shared.syncWithSettings(
            matrixString: settings.machineMatrixString,
            oneRow: settings.matrixOneRow,
            circle: settings.matrixCircle
        )
        wireEdgeDetector()
        wireInputCapture()
        setupDragDrop()
    }

    private func setupDragDrop() {
        DragDropManager.shared.setDragDetectedCallback { [weak self] _ in
            Task { @MainActor [weak self] in
                self?.sendClipboardDragDrop()
            }
        }
        
        NotificationCenter.default.addObserver(forName: .mwbTriggerClipboardPull, object: nil, queue: .main) { [weak self] (_: Notification) in
            Task { @MainActor [weak self] in
                await self?.clipboardManager?.pullLargeData()
            }
        }
    }

    // MARK: - Connect / Disconnect

    func connect() {
        guard connectionState == .disconnected else { return }

        let logIP = settings.windowsIP
        mwbInfo(MWBLog.coordinator, "Connecting to Windows machine at \(logIP):\(MWBConstants.inputPort)")

        let host = settings.windowsIP.trimmingCharacters(in: .whitespacesAndNewlines)
        let securityKey = settings.securityKey
        let machineID = MachineID(rawValue: settings.machineID)
        let port = MWBConstants.inputPort
        let machineName = settings.machineName
        let screenSize = ScreenInfo.mainScreenSizeUInt16

        // --- Create subsystems ---

        let nm = NetworkManager(
            host: host,
            port: port,
            securityKey: securityKey,
            machineID: machineID,
            machineName: machineName,
            screenWidth: screenSize.width,
            screenHeight: screenSize.height
        )

        let cm = ClipboardManager(
            machineID: machineID,
            syncText: settings.syncText,
            syncImages: settings.syncImages,
            syncFiles: settings.syncFiles
        )

        let sl = ServerListener(
            port: port,
            securityKey: securityKey,
            machineID: machineID,
            machineName: machineName,
            screenWidth: screenSize.width,
            screenHeight: screenSize.height,
            settings: settings
        )

        networkManager = nm
        clipboardManager = cm
        serverListener = sl

        // Wire clipboard manager to send via network manager
        Task {
            await cm.setSendPacketCallback { [weak nm] packet in
                await nm?.sendPacket(packet)
            }
        }

        // --- Edge detector configuration ---
        edgeDetector.crossingEdge = settings.crossingEdge

        // --- Start input capture ---
        let captureStarted = inputCapture.start()

        // --- Wire callbacks and start subsystems on actor contexts ---
        connectTask = Task { [weak self] in
            guard let self else { return }

            // Every session dispatches the packets it sees first (the dedup
            // window is shared), so both must report everything.
            let onNextMachine: NextMachineCallback = { [weak self] machineID, x, y in
                Task { @MainActor [weak self] in
                    self?.handleNextMachine(machineID: machineID, x: x, y: y)
                }
            }
            let onControlSignal: ControlSignalCallback = { [weak self] signal in
                Task { @MainActor [weak self] in
                    self?.handleControlSignal(signal)
                }
            }

            // Wire NetworkManager callbacks
            await nm.setCallbacks(
                onMouse: { [weak self] mouseData in
                    Task { @MainActor [weak self] in
                        self?.handleRemoteMouse(mouseData)
                    }
                },
                onKeyboard: { [weak self] keyData in
                    Task { @MainActor [weak self] in
                        self?.handleRemoteKeyboard(keyData)
                    }
                },
                onClipboard: { [weak cm] packet in
                    Task {
                        await cm?.handleIncomingPacket(packet)
                    }
                },
                onNextMachine: onNextMachine,
                onMatrixUpdate: { [weak self] matrix, oneRow, circle in
                    Task { @MainActor [weak self] in
                        self?.handleMatrixUpdate(matrix: matrix, oneRow: oneRow, circle: circle)
                    }
                },
                onControlSignal: onControlSignal
            )

            // Wire ServerListener callbacks
            await sl.setCallbacks(
                onMouse: { [weak self] mouseData in
                    Task { @MainActor [weak self] in
                        self?.handleRemoteMouse(mouseData)
                    }
                },
                onKeyboard: { [weak self] keyData in
                    Task { @MainActor [weak self] in
                        self?.handleRemoteKeyboard(keyData)
                    }
                },
                onClipboard: { [weak cm] packet in
                    Task {
                        await cm?.handleIncomingPacket(packet)
                    }
                },
                onNextMachine: onNextMachine,
                onControlSignal: onControlSignal
            )

            // Connect to Windows machine
            await nm.connect()

            // Once connected, start remaining services
            await self.startServicesAfterConnection(nm: nm, cm: cm, sl: sl)
        }

        // Start observing state changes via AsyncStream
        startObservingState(nm: nm)

        startKeyWatchdog()

        // Start from a clean keyboard. Nothing has been injected yet, so this
        // only clears modifiers left down by an earlier run — their state
        // lives in the window server and outlives the process — which is also
        // why a modifier that is merely being held cannot be spared here.
        inputInjection.releaseInjectedKeys(includingPhysicallyHeld: true)

        connectionState = .connecting
        isSharingEnabled = captureStarted

        if !captureStarted {
            mwbWarning(MWBLog.coordinator, "Input capture not started (accessibility permission may be missing)")
        }
    }

    /// Gracefully disconnects from the remote machine, sending a ByeBye signal.
    func disconnect() async {
        mwbInfo(MWBLog.coordinator, "Disconnecting")
        
        // 1. Send ByeBye signal to remote if connected
        if let nm = networkManager {
            await nm.sendByeBye()
            await nm.disconnect()
        }
        
        // 2. Send ByeBye signal to all inbound connections
        if let sl = serverListener {
            await sl.sendByeBye()
            await sl.stop()
        }
        
        // 3. Clean up other subsystems
        if let hb = heartbeatService { await hb.stop() }
        if let cm = clipboardManager { await cm.stop() }
        
        // 4. Clean up local state
        errorMessage = nil
        statePollTask?.cancel()
        statePollTask = nil
        connectTask?.cancel()
        connectTask = nil
        keyWatchdogTask?.cancel()
        keyWatchdogTask = nil

        networkManager = nil
        serverListener = nil
        heartbeatService = nil
        clipboardManager = nil

        inputCapture.stop()
        inputCapture.crossingActive = false
        edgeDetector.reset()
        inputInjection.reset()
        inputInjection.releaseInjectedKeys()
        remoteIsActive = false

        isCrossingActive = false
        isSharingEnabled = false
        connectionState = .disconnected
        windowsMachineName = ""
        isInitialConnection = true
    }

    /// Performs a graceful shutdown, sending a ByeBye packet before disconnecting.
    func quit() async {
        mwbInfo(MWBLog.coordinator, "Graceful quit requested")
        
        // 1. Perform full graceful disconnect
        await disconnect()
        
        // 2. Give a tiny moment for packets to flush then exit
        try? await Task.sleep(nanoseconds: 100_000_000) // 100ms
        NSApp.terminate(nil)
    }

    // MARK: - Settings Observation

    /// Call when clipboard sync settings change.
    func clipboardSettingsDidChange() {
        Task {
            await clipboardManager?.updateSyncSettings(
                syncText: settings.syncText,
                syncImages: settings.syncImages,
                syncFiles: settings.syncFiles
            )
        }
    }

    /// Call when the matrix layout changes to update the crossing edge.
    func updateCrossingEdgeFromMatrix() {
        let parts = settings.machineMatrixString.split(separator: ",", omittingEmptySubsequences: false).map { String($0).trimmingCharacters(in: .whitespaces) }
        
        let localName = localMachineName
        let remoteName = windowsMachineName
        
        mwbInfo(MWBLog.coordinator, "Updating crossing edge. Local: '\(localName)', Remote: '\(remoteName)', Matrix: \(parts)")
        
        guard !localName.isEmpty && !remoteName.isEmpty else { 
            mwbWarning(MWBLog.coordinator, "Cannot update crossing edge: local or remote name is empty")
            return 
        }
        guard let localIdx = parts.firstIndex(of: localName),
              let remoteIdx = parts.firstIndex(of: remoteName) else {
            mwbWarning(MWBLog.coordinator, "Cannot update crossing edge: local or remote name not found in matrix")
            return
        }
        
        let oneRow = settings.matrixOneRow
        let isCircle = settings.matrixCircle
        
        if oneRow {
            // 1x4 layout
            if remoteIdx > localIdx {
                edgeDetector.crossingEdge = .right
            } else if remoteIdx < localIdx {
                edgeDetector.crossingEdge = .left
            }
            
            // Handle wrap-around
            if isCircle {
                if localIdx == 0 && remoteIdx == 3 {
                    edgeDetector.crossingEdge = .left
                } else if localIdx == 3 && remoteIdx == 0 {
                    edgeDetector.crossingEdge = .right
                }
            }
        } else {
            // 2x2 layout
            let localRow = localIdx / 2
            let localCol = localIdx % 2
            let remoteRow = remoteIdx / 2
            let remoteCol = remoteIdx % 2
            
            if localRow == remoteRow {
                edgeDetector.crossingEdge = remoteCol > localCol ? .right : .left
            } else if localCol == remoteCol {
                edgeDetector.crossingEdge = remoteRow > localRow ? .bottom : .top
            }
            
            // 2x2 doesn't technically wrap the same way in Mouse Without Borders, 
            // but we can just leave it as adjacent only.
        }
    }

    // MARK: - Post-Connection Startup

    private func startServicesAfterConnection(
        nm: NetworkManager,
        cm: ClipboardManager,
        sl: ServerListener
    ) async {
        // Wait for the connection to reach .connected state
        while true {
            guard !Task.isCancelled else { return }
            let state = await nm.state
            if state == .connected {
                break
            }
            if state == .disconnected {
                // Connection failed
                return
            }
            do {
                try await Task.sleep(nanoseconds: 200_000_000) // 200ms
            } catch {
                return
            }
        }

        // Extract handshake results
        let machineID = await nm.machineID
        let connectedName = await nm.connectedMachineName
        let magicHash = await nm.magicHash
        localMachineID = machineID
        windowsMachineName = connectedName
        
        updateCrossingEdgeFromMatrix()

        // Update clipboard manager with the adopted machine ID
        await cm.updateMachineID(machineID)

        // Create HeartbeatService with proper parameters
        let hb = HeartbeatService(
            machineName: settings.machineName,
            screenWidth: ScreenInfo.mainScreenSizeUInt16.width,
            screenHeight: ScreenInfo.mainScreenSizeUInt16.height,
            magicHash: magicHash,
            machineID: machineID,
            generatedKey: false, // User always provides key via settings
            settings: settings
        )
        await hb.bind(networkManager: nm)
        heartbeatService = hb

        // Start heartbeat
        await hb.start()

        // Start clipboard manager
        await cm.start()

        // Start server listener (so Windows can connect back to us)
        await sl.start()

        connectionState = .connected
        errorMessage = nil
        mwbInfo(MWBLog.coordinator, "All services started, connected to \(connectedName)")
    }

    // MARK: - Subsystem Lifecycle (ReopenSockets Pattern)

    /// Stops all subsystems (HeartbeatService, ClipboardManager, ServerListener).
    /// Called when NetworkManager enters .reconnecting or .disconnected state.
    private func stopSubsystems() {
        mwbInfo(MWBLog.coordinator, "Stopping subsystems (ReopenSockets)")
        let hb = heartbeatService
        let cm = clipboardManager
        let sl = serverListener

        Task {
            await hb?.stop()
            await cm?.stop()
            await sl?.stop()
        }
    }

    /// Restarts all subsystems after NetworkManager has reconnected.
    /// Only called for subsequent connections (not the initial one).
    /// Recreates HeartbeatService with fresh handshake params from the new connection.
    private func restartSubsystems(nm: NetworkManager) async {
        // Only restart if we have valid connection info from the new handshake
        let machineID = await nm.machineID
        let magicHash = await nm.magicHash
        let connectedName = await nm.connectedMachineName
        guard machineID != .none else {
            mwbWarning(MWBLog.coordinator, "Skipping subsystem restart: machineID is 0 (handshake may not be complete)")
            return
        }

        localMachineID = machineID
        windowsMachineName = connectedName
        
        updateCrossingEdgeFromMatrix()

        // Update clipboard manager with the adopted machine ID
        await clipboardManager?.updateMachineID(machineID)

        // Recreate HeartbeatService with fresh params from the new connection
        let hb = HeartbeatService(
            machineName: settings.machineName,
            screenWidth: ScreenInfo.mainScreenSizeUInt16.width,
            screenHeight: ScreenInfo.mainScreenSizeUInt16.height,
            magicHash: magicHash,
            machineID: machineID,
            generatedKey: false,
            settings: settings
        )
        await hb.bind(networkManager: nm)
        heartbeatService = hb
        await hb.start()

        // Restart clipboard manager (it will reconnect internally)
        await clipboardManager?.start()

        // Restart server listener
        await serverListener?.start()

        errorMessage = nil
        mwbInfo(MWBLog.coordinator, "All services restarted after reconnection to \(connectedName)")
    }

    // MARK: - State Observation

    private func startObservingState(nm: NetworkManager) {
        statePollTask?.cancel()
        statePollTask = Task { [weak self] in
            for await state in await nm.stateStream {
                guard !Task.isCancelled else { break }
                let name = await nm.connectedMachineName
                let reason = await nm.failureReason

                await MainActor.run { [weak self] in
                    guard let self else { return }
                    self.connectionState = state
                    if !name.isEmpty {
                        self.windowsMachineName = name
                    }
                    // Safety: release input capture if connection lost during crossing
                    if self.isCrossingActive && (state == .reconnecting || state == .disconnected) {
                        mwbWarning(MWBLog.coordinator, "Connection lost during edge crossing, releasing input capture")
                        self.isCrossingActive = false
                        self.inputCapture.crossingActive = false
                        self.edgeDetector.reset()
                        self.inputInjection.reset()
                    }
                    // Propagate error messages from NetworkManager
                    if case .reconnecting = state {
                        self.errorMessage = self.describeFailureReason(reason)
                    } else if case .disconnected = state, case .none = reason {
                        self.errorMessage = nil
                    } else if case .disconnected = state {
                        self.errorMessage = self.describeFailureReason(reason)
                    } else if case .connected = state {
                        self.errorMessage = nil
                    }

                    // A (re-)established connection starts a new packet sequence:
                    // the sender may have come back with an older ID counter
                    // (PowerToys restarts from its last saved PackageID).
                    if state == .connected {
                        PackageDeduplicator.shared.resetInputSequences()
                    }

                    // ReopenSockets pattern: stop all subsystems on disconnect/reconnecting
                    if state == .reconnecting || state == .disconnected {
                        // Release every key the remote put down: their key-ups
                        // will not arrive while the connection is down.
                        self.inputInjection.releaseInjectedKeys()
                        self.remoteIsActive = false
                        self.stopSubsystems()
                    }

                    // Restart subsystems when connection is restored (reconnection only)
                    if state == .connected && !self.isInitialConnection {
                        Task {
                            await self.restartSubsystems(nm: nm)
                        }
                    }

                    // After the first .connected is emitted by the state observer,
                    // mark initial connection as complete so future .connected events
                    // trigger the reconnection path.
                    if state == .connected && self.isInitialConnection {
                        self.isInitialConnection = false
                    }
                }
            }
        }
    }

    // MARK: - Error Messages

    /// Returns a user-facing error message for the given connection failure reason.
    private func describeFailureReason(_ reason: ConnectionFailureReason) -> String? {
        switch reason {
        case .none:
            return nil
        case .connectionRefused:
            return "Connection refused. Check that the Windows machine is running Mouse Without Borders and the IP/port are correct."
        case .timeout:
            return "Connection timed out. Check your network connection and that the Windows machine is reachable."
        case .handshakeFailed:
            return "Handshake failed. Verify that the security key matches on both machines."
        case .protocolMismatch:
            return "The remote machine runs a different PowerToys version. Mouse Without Borders changed its protocol in PowerToys 0.103: update both computers to the same version."
        case .hostUnreachable:
            return "Host unreachable. Check that the IP address is correct and the Windows machine is on the same network."
        case .cancelled:
            return nil
        case .unknown(let message):
            return "Connection error: \(message)"
        }
    }

    // MARK: - Event Wiring: Input Capture -> Edge Detection -> Forwarding

    private func wireInputCapture() {
        // Handle accessibility permission revocation
        inputCapture.onPermissionRevoked = { [weak self] in
            Task { @MainActor [weak self] in
                guard let self else { return }
                mwbError(MWBLog.coordinator, "Accessibility permission revoked mid-session")
                self.errorMessage = "Accessibility permission was revoked. Input capture has been stopped. Please re-grant permission in System Settings."
                self.isSharingEnabled = false
            }
        }

        // Forward mouse events when crossing is active
        inputCapture.onMouseEvent = { [weak self] mouseData in
            Task { @MainActor [weak self] in
                guard let self else { return }
                
                // Track mouse button for drag & drop
                if mouseData.dwFlags == WMMouseMessage.lButtonDown.rawValue {
                    DragDropManager.shared.handleLocalMouseButton(down: true)
                } else if mouseData.dwFlags == WMMouseMessage.lButtonUp.rawValue {
                    DragDropManager.shared.handleLocalMouseButton(down: false)
                }
                
                await self.heartbeatService?.updateActivity()
                guard self.isCrossingActive else { return }
                await self.forwardMouseToRemote(mouseData)
            }
        }

        // Forward keyboard events when crossing is active
        inputCapture.onKeyboardEvent = { [weak self] keyData in
            Task { @MainActor [weak self] in
                guard let self else { return }
                await self.heartbeatService?.updateActivity()
                guard self.isCrossingActive else { return }
                await self.forwardKeyboardToRemote(keyData)
            }
        }

        // Feed mouse position to edge detector
        inputCapture.onMousePosition = { [weak self] vx, vy, screenPoint in
            Task { @MainActor [weak self] in
                self?.edgeDetector.updateCursorPosition(vx: vx, vy: vy, screenPoint: screenPoint)
            }
        }

        // Handle virtual bounds exceeded (cross back to Mac)
        inputCapture.onVirtualBoundsExceeded = { [weak self] vx, vy in
            Task { @MainActor [weak self] in
                guard let self else { return }
                if self.isCrossingActive {
                    mwbInfo(MWBLog.coordinator, "Virtual bounds exceeded: (\(vx), \(vy)). Ending crossing.")
                    self.endCrossing()
                }
            }
        }
    }

    private func wireEdgeDetector() {
        edgeDetector.crossingStart = { [weak self] info in
            Task { @MainActor [weak self] in
                self?.handleCrossingStart(info)
            }
        }
    }

    // MARK: - Crossing Handlers

    private func handleCrossingStart(_ info: CrossingStartInfo) {
        guard !isCrossingActive else { return }

        mwbInfo(MWBLog.coordinator, "Crossing started at \(info.edge.rawValue) edge")
        isCrossingActive = true
        inputCapture.crossingActive = true
        inputInjection.reset()
        // The remote stops sending keyboard packets once the cursor leaves, so
        // any in-flight key-up would be lost. Release what it put down.
        inputInjection.releaseInjectedKeys()
        remoteIsActive = false

        let landing = remoteLandingPosition(for: info.edge, virtualX: info.virtualPosition.x, virtualY: info.virtualPosition.y)
        inputCapture.setVirtualPosition(x: landing.x, y: landing.y, crossingEdge: info.edge)

        // Send NextMachine packet so Windows knows to hand off control.
        // The coordinates represent where the cursor should appear on the remote.
        sendNextMachine(
            targetMachineID: MWBConstants.broadcastDestination,
            x: landing.x,
            y: landing.y
        )
    }

    /// Computes the cursor position (in MWB virtual coords 0-65535) on the remote
    /// machine where the cursor should appear after crossing the given edge.
    ///
    /// Matches the PowerToys logic in MachineStuff.MoveRight/MoveLeft/MoveUp/MoveDown:
    /// - Crossing RIGHT edge → cursor lands at LEFT edge of remote (x = JUMP_PIXELS ≈ 2 physical pixels)
    /// - Crossing LEFT edge  → cursor lands at RIGHT edge of remote (x = max - JUMP_PIXELS)
    /// - Crossing BOTTOM edge → cursor lands at TOP edge of remote (y = JUMP_PIXELS)
    /// - Crossing TOP edge    → cursor lands at BOTTOM edge of remote (y = max - JUMP_PIXELS)
    private func remoteLandingPosition(for edge: CrossingEdge, virtualX: Int32, virtualY: Int32) -> (x: Int32, y: Int32) {
        let max = Int32(MWBConstants.virtualDesktopMax)
        
        // Convert 2 physical pixels (JUMP_PIXELS in Windows) to virtual units (0-65535).
        // Use local main screen bounds as an approximation for the remote screen size.
        let bounds = NSScreen.fullDesktopBounds
        let jumpX: Int32 = Int32((2.0 / bounds.width) * CGFloat(max))
        let jumpY: Int32 = Int32((2.0 / bounds.height) * CGFloat(max))
        
        // Ensure jump isn't too small
        let safeJumpX = Swift.max(2, jumpX)
        let safeJumpY = Swift.max(2, jumpY)

        let cx = Swift.max(0, Swift.min(max, virtualX))
        let cy = Swift.max(0, Swift.min(max, virtualY))

        switch edge {
        case .right:
            return (safeJumpX, cy)
        case .left:
            return (max - safeJumpX, cy)
        case .bottom:
            return (cx, safeJumpY)
        case .top:
            return (cx, max - safeJumpY)
        }
    }

    /// Windows detected cursor reaching its edge toward the Mac — accept control.
    private func handleNextMachine(machineID: MachineID, x: Int32, y: Int32) {
        guard connectionState == .connected else { return }

        if isCrossingActive {
            // If we were already crossing (Mac controlling Windows), and we get a NextMachine,
            // it means Windows is giving control back to us.
            mwbInfo(MWBLog.coordinator, "Received NextMachine while crossing, ending crossing to accept control back")
            endCrossing()
            return
        }

        mwbInfo(MWBLog.coordinator, "Received NextMachine from machine \(machineID) at (\(x), \(y))")
        isCrossingActive = true
        inputCapture.crossingActive = true
        inputInjection.reset()
        // Start from a clean keyboard when taking control back.
        inputInjection.releaseInjectedKeys()
        remoteIsActive = false

        // Warp cursor to the requested position (virtual coords -> screen coords)
        let screenPoint = virtualToScreen(x: x, y: y)
        CGWarpMouseCursorPosition(screenPoint)
        
        // Ask source machine if they are dragging anything
        sendExplorerDragDrop(targetMachineID: machineID)
    }

    // MARK: - Remote Input Handling

    private func handleRemoteMouse(_ data: MouseData) {
        // A button-up must never be dropped: a button-down injected before a
        // transient state change would otherwise stay down forever.
        guard connectionState == .connected || data.wmMessage?.isButtonUp == true else { return }
        noteRemoteActivity()

        // Track remote mouse up for potential drop
        if data.dwFlags == WMMouseMessage.lButtonUp.rawValue {
            DragDropManager.shared.handleRemoteMouseUp()
        }

        // First mouse event from Windows means cursor is returning
        if isCrossingActive {
            endCrossing()
        }

        inputInjection.injectMouse(data)
    }

    private func handleRemoteKeyboard(_ data: KeyboardData) {
        // A key-up must never be dropped either: the key-down may have been
        // injected just before a transient state change.
        guard connectionState == .connected || data.isKeyUp else { return }
        noteRemoteActivity()
        inputInjection.injectKeyboard(data)
    }

    /// Marks that the remote machine is driving this one.
    ///
    /// The first packet after a pause starts a new control session, and any
    /// keyboard state left behind by the previous one would turn its keys into
    /// shortcuts, so everything is released first. PowerToys gets the same
    /// guarantee from `ReleaseAllKeys()` on HideMouse and machine switches;
    /// this also covers hand-offs the remote performs without telling us.
    private func noteRemoteActivity() {
        guard !remoteIsActive else { return }
        remoteIsActive = true
        inputInjection.releaseInjectedKeys()
    }

    // MARK: - Control Hand-off

    /// Handles the packets PowerToys sends when it switches machines
    /// (docs/protocol/05, Handover Protocol). Each is a moment where key-ups
    /// in flight are lost, so each starts from a clean keyboard, exactly like
    /// the reference client — `Receiver.cs` answers HideMouse with
    /// `ReleaseAllKeys()`.
    private func handleControlSignal(_ signal: RemoteControlSignal) {
        switch signal {
        case .remoteLeft:
            // HideMouse: the remote switched away from us. It can leave without
            // our own edge detection firing, so this is the only notice that
            // keys held at that moment will never get their key-up. PowerToys
            // only sends it while another machine is its target, so a crossing
            // still marked active no longer matches reality.
            mwbInfo(MWBLog.coordinator, "Remote stopped controlling this machine (HideMouse)")
            remoteIsActive = false
            if isCrossingActive {
                endCrossing()
            } else {
                inputInjection.releaseInjectedKeys()
            }
        case .remoteTookOver:
            // MachineSwitched: sent right before the first input packet of a
            // new session. A crossing in progress is left alone: when this Mac
            // is the one controlling the remote, PowerToys answers our own
            // NextMachine with MachineSwitched too, and that crossing is real.
            mwbInfo(MWBLog.coordinator, "Remote switched onto this machine (MachineSwitched)")
            remoteIsActive = false
            inputInjection.releaseInjectedKeys()
        }
    }

    // MARK: - Stuck-key Watchdog

    /// Starts the periodic stuck-key check.
    private func startKeyWatchdog() {
        keyWatchdogTask?.cancel()
        keyWatchdogTask = Task { @MainActor [weak self] in
            while !Task.isCancelled {
                do {
                    try await Task.sleep(for: .milliseconds(250))
                } catch {
                    break
                }
                guard let self else { return }
                self.checkStuckKeys()
            }
        }
    }

    /// Releases keys that got stuck with no transition to catch it.
    ///
    /// Two cases, checked four times a second:
    ///
    /// - A tracked key with no fresh key-down for a while: the remote hook
    ///   stopped running while the key was down — the Windows machine locked
    ///   (Win+L), showed a UAC prompt or went to sleep — and its key-up is
    ///   never going to arrive. Windows repeats a held key and PowerToys
    ///   forwards every repeat, so silence means it is not held anymore.
    /// - A modifier that macOS reports as down although neither the remote
    ///   nor the user is holding it: its key-up was lost on the way, or never
    ///   sent, and every key typed now comes out as a shortcut.
    ///   `CGEventSource.keyState` does report injected modifiers (measured on
    ///   macOS 26), which is what makes this checkable at all.
    private func checkStuckKeys() {
        inputInjection.releaseAbandonedKeys()

        // Per-key bits, not keyState: asked about Left Shift, keyState reports
        // Right Shift too, and that released the Shift the user was holding.
        let flags = CGEventSource.flagsState(.combinedSessionState).rawValue
        for keycode in InputInjection.modifierKeycodes where InputCapture.hasModifier(keycode, in: flags) {
            guard !inputInjection.isHolding(keycode), !inputCapture.isPhysicallyHeld(keycode) else { continue }
            inputInjection.releaseStuckModifier(keycode)
        }

        let staleDrops = PackageDeduplicator.shared.takeStaleDropCount()
        if staleDrops > 0 {
            mwbWarning(
                MWBLog.coordinator,
                "Dropped \(staleDrops) stale replayed input packet(s): the sessions to the remote are out of sync")
        }
    }

    // MARK: - Sleep / Wake

    func handleSleep() async {
        mwbInfo(MWBLog.coordinator, "OS Sleep detected, tearing down sockets")
        await disconnect()
    }

    func handleWake() {
        mwbInfo(MWBLog.network, "OS Wake detected, scheduling reconnect")
        connect()
    }

    // MARK: - Forwarding to Remote

    private func forwardMouseToRemote(_ data: MouseData) async {
        guard let nm = networkManager else { return }

        var packet = MWBPacket()
        packet.type = PackageType.mouse.rawValue
        packet.src = localMachineID
        packet.des = MWBConstants.broadcastDestination
        data.write(to: &packet)

        await nm.sendPacket(packet)
    }

    private func forwardKeyboardToRemote(_ data: KeyboardData) async {
        guard let nm = networkManager else { return }

        var packet = MWBPacket()
        packet.type = PackageType.keyboard.rawValue
        packet.src = localMachineID
        packet.des = MWBConstants.broadcastDestination
        data.write(to: &packet)

        await nm.sendPacket(packet)
    }

    // MARK: - Crossing End

    private func endCrossing() {
        mwbInfo(MWBLog.coordinator, "Crossing ended")
        isCrossingActive = false
        inputCapture.crossingActive = false
        edgeDetector.crossingDidEnd()
        // Release what the remote put down so the machine we're handing
        // control to (or back) starts from a clean keyboard.
        inputInjection.releaseInjectedKeys()
    }

    // MARK: - NextMachine

    private func sendNextMachine(targetMachineID: MachineID, x: Int32, y: Int32) {
        guard let nm = networkManager else { return }

        var packet = MWBPacket()
        packet.type = PackageType.nextMachine.rawValue
        packet.src = localMachineID
        packet.des = targetMachineID

        var mouseData = MouseData()
        mouseData.x = x
        mouseData.y = y
        mouseData.wheelDelta = Int32(bitPattern: localMachineID.rawValue)
        mouseData.write(to: &packet)

        Task {
            await nm.sendPacket(packet)
        }
    }

    private func sendExplorerDragDrop(targetMachineID: MachineID) {
        guard let nm = networkManager else { return }
        
        var packet = MWBPacket()
        packet.type = PackageType.explorerDragDrop.rawValue
        packet.src = localMachineID
        packet.des = targetMachineID
        
        Task {
            await nm.sendPacket(packet)
        }
    }
    
    private func sendClipboardDragDrop() {
        guard let nm = networkManager else { return }
        
        var packet = MWBPacket()
        packet.type = PackageType.clipboardDragDrop.rawValue
        packet.src = localMachineID
        packet.des = MWBConstants.broadcastDestination
        
        Task {
            await nm.sendPacket(packet)
        }
    }

    // MARK: - Matrix Broadcasting

    func broadcastMatrix(slots: [String], oneRow: Bool, circle: Bool) async {
        guard let nm = networkManager else { return }

        // Compile flags: SwapFlag (2) = circle, TwoRowFlag (4) = !oneRow
        var flags: UInt8 = PackageType.matrix.rawValue
        if circle { flags |= 2 }
        if !oneRow { flags |= 4 }

        for (index, name) in slots.enumerated() {
            var packet = MWBPacket()
            packet.type = flags
            packet.src = MachineID(rawValue: UInt32(index + 1)) // Src is 1 to 4
            packet.des = MWBConstants.broadcastDestination

            packet.machineName = name
            await nm.sendPacket(packet)
        }
        
        // Ensure local state is updated immediately
        MachinePool.shared.syncWithSettings(
            matrixString: slots.joined(separator: ","),
            oneRow: oneRow,
            circle: circle
        )
        updateCrossingEdgeFromMatrix()
    }

    private func handleMatrixUpdate(matrix: [String], oneRow: Bool, circle: Bool) {
        mwbInfo(MWBLog.coordinator, "Handling matrix update: \(matrix), oneRow: \(oneRow), circle: \(circle)")
        settings.machineMatrixString = matrix.joined(separator: ",")
        settings.matrixOneRow = oneRow
        settings.matrixCircle = circle
        
        MachinePool.shared.syncWithSettings(
            matrixString: settings.machineMatrixString,
            oneRow: oneRow,
            circle: circle
        )
        
        // Refresh the crossing edge based on the new topology
        updateCrossingEdgeFromMatrix()
    }

    /// Convert MWB virtual desktop coordinates (0-65535) to macOS screen coordinates.
    private func virtualToScreen(x: Int32, y: Int32) -> CGPoint {
        // Use the centralized coordinate mapping from ScreenInfo which correctly
        // handles Quartz coordinates (top-left origin).
        return ScreenInfo.virtualToScreen(x: x, y: y)
    }
}
