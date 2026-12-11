import AppKit
import CoreGraphics
import os.log

/// Injects mouse and keyboard events into macOS via CGEvent.
///
/// Maps MWB virtual desktop coordinates (0-65535) to local NSScreen
/// coordinates and posts events at the HID event tap level.
///
/// Usage is expected from a single callback path (NetworkManager / ServerListener
/// receive pump), so no internal synchronization is required.
final class InputInjection {

    // MARK: - State

    /// Last mapped screen position, tracked for delta calculation.
    private var lastPosition: CGPoint = .zero

    /// Whether we have ever received a mouse event. The first event
    /// after a crossing should warp the cursor to the target position
    /// rather than posting a relative delta.
    private var needsWarp = true

    /// PowerToys MOVE_MOUSE_RELATIVE threshold. When |X| and |Y| both
    /// exceed this value, coordinates represent a relative pixel offset.
    private static let moveMouseRelative: Int32 = 100_000

    /// Keys whose key-down this class injected, with the time of the newest
    /// key-down packet for each: exactly the keys
    /// ``releaseInjectedKeys(includingPhysicallyHeld:)`` undoes.
    ///
    /// The date matters for keys that were abandoned rather than handed over.
    /// Windows repeats a key that is really held — modifier keys included —
    /// and PowerToys forwards every repeat, so a key with no fresh key-down
    /// for a while is not being held anymore (see ``releaseAbandonedKeys(now:)``).
    private var injectedDownKeys = [UInt16: Date]()

    /// Mouse buttons (raw values) whose button-down this class injected and
    /// whose button-up has not been injected yet.
    private var injectedDownButtons = Set<UInt32>()

    /// Replaced in tests, so that the real logic runs without posting anything.
    var eventPoster: (CGEvent) -> Void = { $0.post(tap: .cghidEventTap) }

    /// Whether a modifier key is physically held on this Mac: the capture
    /// tap's view of the keyboard (``InputCapture/isPhysicallyHeld(_:)``).
    ///
    /// Not `CGEventSource.keyState`, which reports injected keys just the
    /// same — a modifier left down by an injection would pass for one the
    /// user is holding and never be released. The default treats nothing as
    /// held, which errs on the side of releasing.
    private let physicalKeyIsDown: (UInt16) -> Bool

    init(physicalKeyIsDown: @escaping (UInt16) -> Bool = { _ in false }) {
        self.physicalKeyIsDown = physicalKeyIsDown
    }

    // MARK: - Coordinate mapping

    /// Returns the main display bounds in Quartz (top-left origin) coordinates.
    /// CGEvent uses Quartz coordinates, not NSScreen (bottom-left origin).
    var screenBoundsProvider: () -> CGRect = { NSScreen.fullDesktopBounds }
    
    private var mainScreenBounds: CGRect {
        screenBoundsProvider()
    }

    /// Maps an MWB virtual desktop coordinate (0-65535) to a Quartz screen point.
    ///
    /// Both MWB and Quartz use top-left origin, so no Y-flip is needed.
    func mapVirtualToScreen(x: Int32, y: Int32) -> CGPoint {
        let bounds = mainScreenBounds
        let max = CGFloat(MWBConstants.virtualDesktopMax)

        let screenX = bounds.minX + (CGFloat(x) / max) * bounds.width
        let screenY = bounds.minY + (CGFloat(y) / max) * bounds.height

        return CGPoint(x: screenX, y: screenY)
    }

    // MARK: - Cursor warping

    /// Moves the cursor to an absolute position without generating events.
    ///
    /// Should be called once on the first mouse packet after a crossing
    /// to snap the cursor to the correct entry position.
    func warpCursor(to point: CGPoint) {
        CGWarpMouseCursorPosition(point)
        lastPosition = point
        needsWarp = false
    }

    // MARK: - Mouse injection

    /// Injects a mouse event based on MWB MouseData.
    ///
    /// Handles movement, button clicks, and scroll wheel events.
    /// On the first packet after a crossing, the cursor is warped to
    /// the target position instead of posting a relative move.
    func injectMouse(_ data: MouseData) {
        guard let message = data.wmMessage else {
            mwbWarning(MWBLog.input, "Inject mouse: unknown WM message")
            return
        }

        // Detect relative mouse coordinates (PowerToys MoveMouseRelatively).
        // When |X| and |Y| both exceed the threshold, extract pixel deltas.
        if abs(data.x) >= Self.moveMouseRelative && abs(data.y) >= Self.moveMouseRelative {
            let dx = data.x >= 0 ? data.x - Self.moveMouseRelative : data.x + Self.moveMouseRelative
            let dy = data.y >= 0 ? data.y - Self.moveMouseRelative : data.y + Self.moveMouseRelative
            handleRelativeMove(dx: CGFloat(dx), dy: CGFloat(dy))
            return
        }

        mwbDebug(MWBLog.input, "Inject mouse: \(String(describing: message)) at (\(data.x), \(data.y))")

        let target = mapVirtualToScreen(x: data.x, y: data.y)

        switch message {
        case .mouseMove:
            handleMouseMove(to: target)
        case .lButtonDown:
            postMouseButtonEvent(.leftMouseDown, at: target)
        case .lButtonUp:
            postMouseButtonEvent(.leftMouseUp, at: target)
        case .rButtonDown:
            postMouseButtonEvent(.rightMouseDown, at: target)
        case .rButtonUp:
            postMouseButtonEvent(.rightMouseUp, at: target)
        case .mButtonDown:
            postMouseButtonEvent(.otherMouseDown, at: target, button: .center)
        case .mButtonUp:
            postMouseButtonEvent(.otherMouseUp, at: target, button: .center)
        case .mouseWheel:
            handleScrollWheel(delta: data.wheelDelta, at: target, horizontal: false)
        case .mouseHWheel:
            handleScrollWheel(delta: data.wheelDelta, at: target, horizontal: true)
        }
    }

    // MARK: - Mouse helpers

    private func handleMouseMove(to target: CGPoint) {
        if needsWarp {
            warpCursor(to: target)
            return
        }

        let dx = target.x - lastPosition.x
        let dy = target.y - lastPosition.y

        guard let event = CGEvent(
            mouseEventSource: nil,
            mouseType: .mouseMoved,
            mouseCursorPosition: target,
            mouseButton: .left
        ) else {
            mwbError(MWBLog.input, "Failed to create mouse move CGEvent")
            return
        }

        event.setIntegerValueField(.mouseEventDeltaX, value: Int64(dx))
        event.setIntegerValueField(.mouseEventDeltaY, value: Int64(dy))
        post(event)

        lastPosition = target
    }

    private func handleRelativeMove(dx: CGFloat, dy: CGFloat) {
        // Get current cursor position for the event location
        let current = NSEvent.mouseLocation
        // Convert from AppKit (bottom-left) to Quartz (top-left) coordinates
        let screen_height = mainScreenBounds.height
        let location = CGPoint(x: current.x, y: screen_height - current.y)
        let target = CGPoint(x: location.x + dx, y: location.y + dy)

        guard let event = CGEvent(
            mouseEventSource: nil,
            mouseType: .mouseMoved,
            mouseCursorPosition: target,
            mouseButton: .left
        ) else {
            mwbError(MWBLog.input, "Failed to create relative mouse CGEvent")
            return
        }

        event.setIntegerValueField(.mouseEventDeltaX, value: Int64(dx))
        event.setIntegerValueField(.mouseEventDeltaY, value: Int64(dy))
        post(event)

        lastPosition = target
    }

    private func postMouseButtonEvent(
        _ type: CGEventType,
        at location: CGPoint,
        button: CGMouseButton = .left
    ) {
        // Warp to target if this is the first event after crossing
        if needsWarp {
            warpCursor(to: location)
        }

        guard let event = CGEvent(
            mouseEventSource: nil,
            mouseType: type,
            mouseCursorPosition: location,
            mouseButton: button
        ) else {
            mwbError(MWBLog.input, "Failed to create mouse button CGEvent")
            return
        }

        // For middle button, set the mouse button number
        if button == .center {
            event.setIntegerValueField(.mouseEventButtonNumber, value: Int64(button.rawValue))
        }

        post(event)
        lastPosition = location

        switch type {
        case .leftMouseDown, .rightMouseDown, .otherMouseDown:
            injectedDownButtons.insert(button.rawValue)
        case .leftMouseUp, .rightMouseUp, .otherMouseUp:
            injectedDownButtons.remove(button.rawValue)
        default:
            break
        }
    }

    private func handleScrollWheel(delta: Int32, at location: CGPoint, horizontal: Bool) {
        if needsWarp {
            warpCursor(to: location)
        }

        // MWB sends +/-120 per notch (WHEEL_DELTA). Convert to pixel scroll.
        // macOS convention: positive = scroll up / scroll left.
        // WHEEL_DELTA positive in MWB = scroll away from user = scroll up (negative Y in macOS).
        let pixelDelta = Int32(CGFloat(delta) / 120.0 * 3.0)

        guard let event = CGEvent(
            scrollWheelEvent2Source: nil,
            units: .pixel,
            wheelCount: 1,
            wheel1: horizontal ? pixelDelta : -pixelDelta,
            wheel2: 0,
            wheel3: 0
        ) else {
            mwbError(MWBLog.input, "Failed to create scroll wheel CGEvent")
            return
        }

        event.setIntegerValueField(.scrollWheelEventIsContinuous, value: 0)
        post(event)
    }

    // MARK: - Keyboard injection

    /// Event flags that say which group a key belongs to rather than which
    /// modifiers are held; macOS adds them when a key event is created.
    private static let classFlags: CGEventFlags = [.maskSecondaryFn, .maskNumericPad, .maskHelp]

    /// Caps Lock, the one key whose state is carried by its events (see
    /// ``capsLockOn(pressing:capsOn:)``).
    static let capsLockKeycode: UInt16 = 0x39

    /// Keys whose numeric-pad flag is part of what they are: the keypad and
    /// the arrow keys.
    private static let keypadKeycodes: Set<UInt16> = [
        0x41, 0x43, 0x45, 0x4B, 0x4E, 0x51, 0x52, 0x53, 0x54, 0x55,
        0x56, 0x57, 0x58, 0x59, 0x5B, 0x5C, 0x7B, 0x7C, 0x7D, 0x7E,
    ]

    /// The flags a posted key event must carry: the modifiers that are held,
    /// plus the numeric-pad flag for the keys it belongs to.
    ///
    /// Creating a key event marks the function, navigation and arrow keys with
    /// the Fn modifier and the keypad keys with the numeric-pad one. For a
    /// physical key that flag leaves again with the key-up; for a posted one
    /// nothing removes it, and macOS keeps it in the session state: every
    /// later key arrives flagged as Fn, and the first modifier pressed after
    /// it makes the Fn key itself count as held — which turns letters into
    /// Globe-key shortcuts (dictation, the emoji picker) until something
    /// resets the modifiers. Measured on macOS 26: the flag is set when the
    /// event is created, and the session keeps it whatever source state or
    /// tap the event is posted with; taking it off the event is what avoids it.
    static func flagsForInjection(_ flags: CGEventFlags, keycode: UInt16) -> CGEventFlags {
        var result = flags.subtracting(classFlags)
        if keypadKeycodes.contains(keycode) {
            result.insert(.maskNumericPad)
        }
        return result
    }

    /// Whether the Caps Lock event being built states the state Caps Lock must
    /// have once it is delivered: a press flips it, a release keeps it.
    ///
    /// Caps Lock reaches macOS as a `flagsChanged` on press and another on
    /// release, and the session takes the state from the Caps Lock bit in the
    /// event: left to itself each posted event flips the state, so the release
    /// undid the press and Caps Lock never stayed on (measured on macOS 26).
    static func capsLockOn(pressing: Bool, capsOn: Bool) -> Bool {
        pressing ? !capsOn : capsOn
    }

    /// Creates a key event with ``flagsForInjection(_:keycode:)`` applied.
    private static func keyboardEvent(keycode: UInt16, keyDown: Bool) -> CGEvent? {
        guard let event = CGEvent(keyboardEventSource: nil, virtualKey: keycode, keyDown: keyDown) else {
            return nil
        }
        event.setIntegerValueField(.keyboardEventKeycode, value: Int64(keycode))
        var flags = flagsForInjection(event.flags, keycode: keycode)
        if keycode == Self.capsLockKeycode {
            let on = CGEventSource.flagsState(.combinedSessionState).contains(.maskAlphaShift)
            if Self.capsLockOn(pressing: keyDown, capsOn: on) {
                flags.insert(.maskAlphaShift)
            } else {
                flags.remove(.maskAlphaShift)
            }
        }
        event.flags = flags
        return event
    }

    /// Injects a keyboard event based on MWB KeyboardData.
    ///
    /// Maps the Windows VK code to a macOS keycode via ``KeyCodeMapper``
    /// and posts a key down or key up event. Unmapped VK codes are silently
    /// ignored.
    func injectKeyboard(_ data: KeyboardData) {
        let profile: KeyboardLayoutProfile = CachedSettings.abnt2Keyboard ? .abnt2 : .us
        guard let macOSKeycode = KeyCodeMapper.vkToMacOS(vkCode: data.vkCode, profile: profile) else {
            mwbDebug(MWBLog.input, "Inject keyboard: unmapped VK code \(data.vkCode)")
            return
        }

        guard let event = Self.keyboardEvent(keycode: macOSKeycode, keyDown: !data.isKeyUp) else {
            mwbError(MWBLog.input, "Failed to create keyboard CGEvent for keycode \(macOSKeycode)")
            return
        }

        mwbDebug(
            MWBLog.input,
            "Inject keyboard: VK \(data.vkCode) -> keycode \(macOSKeycode) "
                + "[\(data.isKeyUp ? "up" : "down")]")

        post(event)

        if data.isKeyUp {
            injectedDownKeys.removeValue(forKey: macOSKeycode)
        } else {
            injectedDownKeys[macOSKeycode] = Date()
        }
    }

    // MARK: - Own-event identification

    /// Tag written to `kCGEventSourceUserData` on every event this class posts.
    static let injectedEventTag: Int64 = 0x4D57_4243_4C54 // "MWBCLT"

    /// Whether `event` was injected by this process.
    ///
    /// ``InputCapture``'s tap is an *active* tap at the HID level, the same
    /// level ``post(_:)`` writes to, so it sees every event injected here. The
    /// tag lets the tap recognize its own output and leave it alone — the macOS
    /// counterpart of PowerToys ignoring its own injected input in
    /// `InputHook.HookCallback` (`RealData` / `LLKHF_INJECTED`).
    static func isOwnInjectedEvent(_ event: CGEvent) -> Bool {
        if event.getIntegerValueField(.eventSourceUserData) == injectedEventTag {
            return true
        }
        // Anything posted without the tag still carries this process' ID;
        // physical events never do.
        return event.getIntegerValueField(.eventSourceUnixProcessID) == Int64(ProcessInfo.processInfo.processIdentifier)
    }

    /// Marks `event` as ours and posts it at the HID tap.
    private func post(_ event: CGEvent) {
        event.setIntegerValueField(.eventSourceUserData, value: Self.injectedEventTag)
        eventPoster(event)
    }

    // MARK: - Key release (PowerToys ReleaseAllKeys)

    /// Modifiers that turn plain keys into shortcuts, and the keycodes behind
    /// them (left and right).
    ///
    /// Caps Lock and Fn are left out on purpose: Caps Lock only toggles, and
    /// a lone Fn key-up can be taken for a tap of the Globe key.
    static let modifierKeycodes: [UInt16] = [
        0x38, 0x3C,  // Shift
        0x3B, 0x3E,  // Control
        0x3A, 0x3D,  // Option
        0x37, 0x36,  // Command
    ]

    private static let modifierNames: [UInt16: String] = [
        0x38: "Left Shift", 0x3C: "Right Shift",
        0x3B: "Left Control", 0x3E: "Right Control",
        0x3A: "Left Option", 0x3D: "Right Option",
        0x37: "Left Command", 0x36: "Right Command",
    ]

    /// How long a key may go without a fresh key-down packet before it counts
    /// as abandoned.
    ///
    /// Windows starts repeating a held key after at most one second and
    /// PowerToys forwards every repeat, so this much silence on one key means
    /// the remote side stopped sending it — not that it is still held.
    var abandonedKeyTimeout: TimeInterval = 3

    /// Releases every modifier nobody is holding, then every key and button
    /// this class injected.
    ///
    /// The macOS counterpart of PowerToys' `ReleaseAllKeys()` (InitAndCleanup.cs),
    /// which the reference calls whenever control moves to or from a machine and
    /// when the connection drops. Keys the user is physically holding on this
    /// Mac are left alone — unless `includingPhysicallyHeld` is set, for a
    /// clean start: a modifier left down by an earlier run cannot be told from
    /// one that is being held.
    func releaseInjectedKeys(includingPhysicallyHeld: Bool = false) {
        releaseUnheldModifiers(includingPhysicallyHeld: includingPhysicallyHeld)

        let keys = injectedDownKeys.keys.sorted()
        let buttons = injectedDownButtons.sorted()
        injectedDownKeys.removeAll()
        injectedDownButtons.removeAll()

        for keycode in keys {
            postKeyRelease(keycode: keycode)
        }
        for button in buttons {
            postButtonRelease(button)
        }

        if !keys.isEmpty || !buttons.isEmpty {
            mwbInfo(
                MWBLog.input,
                "Released remote-held input: \((keys.map(Self.keyName) + buttons.map(Self.buttonName)).joined(separator: ", "))")
        }
    }

    /// Releases every modifier keycode that is neither tracked as held by the
    /// remote nor physically held on this Mac — each key on its own, so that a
    /// held left ⌘ does not spare a right ⌘ nobody is holding.
    ///
    /// A modifier left down by an earlier session, by an older build or by
    /// another app has to be cleared blindly, since nothing here tracked it;
    /// a key-up for a key that is not down is a no-op. Which ones the user is
    /// holding comes from the capture tap (``physicalKeyIsDown``).
    private func releaseUnheldModifiers(includingPhysicallyHeld: Bool) {
        for keycode in Self.modifierKeycodes {
            // A key the remote put down is released with the tracked keys.
            if injectedDownKeys[keycode] != nil { continue }
            if !includingPhysicallyHeld && physicalKeyIsDown(keycode) { continue }
            postKeyRelease(keycode: keycode)
        }
    }

    /// Whether the remote is holding `keycode` down: its key-down was injected
    /// and the key-up has not come yet.
    func isHolding(_ keycode: UInt16) -> Bool {
        injectedDownKeys[keycode] != nil
    }

    /// Releases a modifier that is down on this Mac although neither the
    /// remote nor the user is holding it — it was left down by a key-up that
    /// never landed, from anywhere. Found by ``AppCoordinator/checkStuckKeys()``.
    func releaseStuckModifier(_ keycode: UInt16) {
        mwbWarning(MWBLog.input, "Released stuck modifier: \(Self.keyName(keycode))")
        postKeyRelease(keycode: keycode)
    }

    /// Keys in `down` whose newest key-down is older than `timeout`.
    static func abandonedKeys(in down: [UInt16: Date], now: Date, timeout: TimeInterval) -> [UInt16] {
        down.filter { now.timeIntervalSince($0.value) > timeout }.keys.sorted()
    }

    /// Releases tracked keys that have had no fresh key-down packet for
    /// ``abandonedKeyTimeout``.
    ///
    /// Their key-up will never arrive: the remote hook stopped running while
    /// the key was down — the Windows machine locked (Win+L), showed a UAC
    /// prompt or went to sleep — and nothing else would ever release them.
    /// Judged per key, so that it also catches a key-up lost while the user
    /// went on typing.
    @discardableResult
    func releaseAbandonedKeys(now: Date = Date()) -> [String] {
        let abandoned = Self.abandonedKeys(in: injectedDownKeys, now: now, timeout: abandonedKeyTimeout)
        guard !abandoned.isEmpty else { return [] }

        for keycode in abandoned {
            injectedDownKeys.removeValue(forKey: keycode)
            postKeyRelease(keycode: keycode)
        }

        let names = abandoned.map(Self.keyName)
        mwbWarning(MWBLog.input, "Released keys abandoned by the remote: \(names.joined(separator: ", "))")
        return names
    }

    /// Posts a synthetic key-up event for the given keycode at the HID tap.
    private func postKeyRelease(keycode: UInt16) {
        guard let event = Self.keyboardEvent(keycode: keycode, keyDown: false) else {
            mwbError(MWBLog.input, "Failed to create key-up CGEvent for keycode \(keycode)")
            return
        }
        post(event)
    }

    /// Posts a synthetic button-up event at the current cursor position.
    private func postButtonRelease(_ button: UInt32) {
        let mouseButton = CGMouseButton(rawValue: button) ?? .left
        let type: CGEventType
        switch mouseButton {
        case .right: type = .rightMouseUp
        case .center: type = .otherMouseUp
        default: type = .leftMouseUp
        }

        let position = CGEvent(source: nil)?.location ?? lastPosition
        guard let event = CGEvent(
            mouseEventSource: nil,
            mouseType: type,
            mouseCursorPosition: position,
            mouseButton: mouseButton
        ) else {
            mwbError(MWBLog.input, "Failed to create mouse-up CGEvent for button \(button)")
            return
        }
        if mouseButton == .center {
            event.setIntegerValueField(.mouseEventButtonNumber, value: Int64(mouseButton.rawValue))
        }
        post(event)
    }

    private static func keyName(_ keycode: UInt16) -> String {
        modifierNames[keycode] ?? "key 0x\(String(keycode, radix: 16, uppercase: true))"
    }

    private static func buttonName(_ button: UInt32) -> String {
        switch CGMouseButton(rawValue: button) {
        case .right: return "right button"
        case .center: return "middle button"
        default: return "left button"
        }
    }

    // MARK: - Reset

    /// Resets the injection state.
    ///
    /// Should be called when a crossing ends or the connection is lost,
    /// so the next incoming event will trigger a cursor warp. It does not
    /// touch tracked keys: call ``releaseInjectedKeys()`` for those.
    func reset() {
        lastPosition = .zero
        needsWarp = true
    }
}
