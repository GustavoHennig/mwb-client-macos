import AppKit
import CoreGraphics
import os.log

/// Captures local mouse and keyboard events via CGEventTap and converts them
/// to MWB protocol format for forwarding to a remote machine.
///
/// Uses a class (not actor) because CGEventTap callbacks are C function pointers
/// that require a global bridging context.
///
/// Thread safety: All public API is called from the main thread. The event tap
/// callback runs on the main run loop (CFMachPort / RunLoopSource). The
/// `crossingActive` flag is a simple Bool read in the callback -- it must only
/// be set from the main thread to avoid races.
final class InputCapture {

  // MARK: - Types

  /// Callback invoked with a ``MouseData`` packet whenever a local mouse event
  /// is captured (including during crossing, before suppression).
  typealias MouseCallback = @Sendable (MouseData) -> Void

  /// Callback for mouse position tracking (e.g. edge detection). Includes
  /// the absolute virtual coordinates (0-65535) and screen-space point.
  typealias MousePositionCallback = @Sendable (Int32, Int32, CGPoint) -> Void

  /// Callback invoked with a ``KeyboardData`` packet whenever a local keyboard
  /// event is captured (including during crossing, before suppression).
  typealias KeyboardCallback = @Sendable (KeyboardData) -> Void

  // MARK: - Public state

  /// When true, captured events are suppressed (not delivered to the system)
  /// and only forwarded via callbacks.
  var crossingActive = false {
    didSet {
      if crossingActive {
        crossingStartTime = Date()
      }
    }
  }

  /// The timestamp when the current crossing started. Used to debounce immediate cross-backs.
  private var crossingStartTime: Date = .distantPast

  /// Virtual cursor position while crossing (0-65535).
  /// Tracked by accumulating deltas so the physical cursor doesn't hit screen edges.
  private(set) var virtualX: Int32 = 0
  private(set) var virtualY: Int32 = 0

  /// Sets the initial virtual position when crossing starts.
  func setVirtualPosition(x: Int32, y: Int32, crossingEdge: CrossingEdge = .right) {
    self.virtualX = x
    self.virtualY = y
    self.activeCrossingEdge = crossingEdge
  }

  /// Which edge the cursor crossed to enter the remote machine.
  /// Used to determine when the virtual cursor has crossed back toward Mac.
  private var activeCrossingEdge: CrossingEdge = .right

  /// Callback invoked when the virtual cursor crosses back off the remote screen
  /// (e.g., virtualX < 0 or > 65535).
  var onVirtualBoundsExceeded: (@Sendable (Int32, Int32) -> Void)?

  /// Whether the event tap is currently running.
  private(set) var isRunning = false

  /// The time of the last captured user input event.
  private(set) var lastInputTimestamp = Date.distantPast

  // MARK: - Callbacks

  var onMouseEvent: MouseCallback?
  var onMousePosition: MousePositionCallback?
  var onKeyboardEvent: KeyboardCallback?

  /// Called when accessibility permission is revoked while the event tap is running.
  var onPermissionRevoked: (@Sendable () -> Void)?

  // MARK: - Private state

  /// The CFMachPort for the event tap. Exposed as ``fileprivate`` so the
  /// file-level C callback can re-enable the tap after a timeout.
  private(set) fileprivate var eventTap: CFMachPort?
  private var runLoopSource: CFRunLoopSource?

  /// Screen bounds in Quartz (top-left origin) coordinates. Cached on start().
  private var screenBounds: CGRect = NSScreen.fullDesktopBounds

  /// Timer for periodic accessibility permission checks.
  private var permissionCheckTimer: DispatchSourceTimer?

  // MARK: - Local key state

  /// Keys whose press was delivered to this Mac and whose release has not
  /// come yet.
  ///
  /// The window server only changes a key's state from events that reach it.
  /// While crossing, presses are swallowed — the remote machine gets them
  /// instead — so the release of anything in here is always let through:
  /// swallowing it would leave the key stuck down on this Mac for good, and
  /// every later keystroke would come out as a shortcut.
  private var locallyDownKeys = Set<UInt16>()

  /// Modifier keys physically held on this Mac, as seen by the tap.
  ///
  /// `CGEventSource.keyState` reports injected modifiers just the same
  /// (measured on macOS 26: a ⌘ key-down posted by any process shows up as a
  /// down key), so it cannot by itself tell a key the user is holding from one
  /// left down by an injection. The tap sees every physical event, and only
  /// those, so it can.
  private var physicallyDownModifiers = Set<UInt16>()

  /// Whether a modifier key is physically held on this Mac right now.
  ///
  /// False for a modifier the tap has not seen since it started: whatever its
  /// state, the keyboard was cleared on connect.
  func isPhysicallyHeld(_ keycode: UInt16) -> Bool {
    physicallyDownModifiers.contains(keycode)
  }

  // MARK: - Accessibility permission

  /// Returns whether the app has been granted Accessibility permission.
  static func hasAccessibilityPermission() -> Bool {
    AXIsProcessTrusted()
  }

  /// Prompts the user to grant Accessibility permission by showing a
  /// system dialog that opens System Preferences.
  static func requestAccessibilityPermission() {
    // Use the raw CFString value to avoid Swift 6 concurrency warning
    // on the global kAXTrustedCheckOptionPrompt var.
    let promptKey = "AXTrustedCheckOptionPrompt" as CFString
    let options: CFDictionary = [promptKey: true] as CFDictionary
    AXIsProcessTrustedWithOptions(options)
  }

  /// Shows a user-facing alert informing them that Accessibility permission is required,
  /// with an option to open the relevant System Settings pane.
  @MainActor
  static func showPermissionAlert() {
    let alert = NSAlert()
    alert.messageText = "Accessibility Permission Required"
    alert.informativeText =
      "Mouse Without Borders needs Accessibility permission to capture and inject mouse/keyboard events."
    alert.addButton(withTitle: "Open System Settings")
    alert.addButton(withTitle: "Cancel")
    let accessory = NSView(frame: NSRect(x: 0, y: 0, width: 240, height: 0))
    alert.accessoryView = accessory

    let response = alert.runModal()
    if response == .alertFirstButtonReturn {
      if let url = URL(
        string: "x-apple.systempreferences:com.apple.preference.security?Privacy_Accessibility")
      {
        NSWorkspace.shared.open(url)
      } else {
        requestAccessibilityPermission()
      }
    }
  }

  // MARK: - Lifecycle

  /// Creates the event tap and installs it on the current run loop.
  ///
  /// Must be called from the main thread. The tap listens at
  /// `kCGHIDEventTap` for mouse move, button, scroll, and keyboard events.
  ///
  /// - Returns: `true` if the tap was created and installed successfully.
  func start() -> Bool {
    guard !isRunning else { return true }

    guard InputCapture.hasAccessibilityPermission() else {
      mwbWarning(MWBLog.input, "Accessibility permission not granted, requesting")
      InputCapture.requestAccessibilityPermission()
      return false
    }

    mwbInfo(MWBLog.input, "Starting input capture")

    // Cache the main display bounds for coordinate mapping.
    screenBounds = NSScreen.fullDesktopBounds

    // Store self in the global bridge so the C callback can reach it.
    inputCaptureBridge = self

    // Build the event mask: mouse move, all button clicks, scroll, keyboard.
    // Broken into sub-expressions to avoid Swift type-checker timeout.
    let mouseMovedBit = 1 << CGEventType.mouseMoved.rawValue
    let leftDownBit = 1 << CGEventType.leftMouseDown.rawValue
    let leftUpBit = 1 << CGEventType.leftMouseUp.rawValue
    let rightDownBit = 1 << CGEventType.rightMouseDown.rawValue
    let rightUpBit = 1 << CGEventType.rightMouseUp.rawValue
    let otherDownBit = 1 << CGEventType.otherMouseDown.rawValue
    let otherUpBit = 1 << CGEventType.otherMouseUp.rawValue
    let leftDraggedBit = 1 << CGEventType.leftMouseDragged.rawValue
    let rightDraggedBit = 1 << CGEventType.rightMouseDragged.rawValue
    let otherDraggedBit = 1 << CGEventType.otherMouseDragged.rawValue
    let scrollBit = 1 << CGEventType.scrollWheel.rawValue
    let keyDownBit = 1 << CGEventType.keyDown.rawValue
    let keyUpBit = 1 << CGEventType.keyUp.rawValue
    let flagsChangedBit = 1 << CGEventType.flagsChanged.rawValue

    let eventMask = CGEventMask(
      mouseMovedBit | leftDownBit | leftUpBit
        | rightDownBit | rightUpBit
        | otherDownBit | otherUpBit
        | leftDraggedBit | rightDraggedBit | otherDraggedBit
        | scrollBit
        | keyDownBit | keyUpBit | flagsChangedBit
    )

    guard
      let tap = CGEvent.tapCreate(
        tap: .cghidEventTap,
        place: .headInsertEventTap,
        options: .defaultTap,
        eventsOfInterest: eventMask,
        callback: eventTapCallback,
        userInfo: nil
      )
    else {
      inputCaptureBridge = nil
      return false
    }

    eventTap = tap
    runLoopSource = CFMachPortCreateRunLoopSource(kCFAllocatorDefault, tap, 0)

    if let source = runLoopSource {
      CFRunLoopAddSource(CFRunLoopGetMain(), source, .commonModes)
    }

    CGEvent.tapEnable(tap: tap, enable: true)
    isRunning = true

    startPermissionMonitor()

    return true
  }

  /// Disables and removes the event tap from the run loop.
  func stop() {
    guard isRunning else { return }
    mwbInfo(MWBLog.input, "Stopping input capture")

    if let tap = eventTap {
      CGEvent.tapEnable(tap: tap, enable: false)
    }

    if let source = runLoopSource {
      CFRunLoopRemoveSource(CFRunLoopGetMain(), source, .commonModes)
    }

    eventTap = nil
    runLoopSource = nil
    inputCaptureBridge = nil
    isRunning = false

    locallyDownKeys.removeAll()
    physicallyDownModifiers.removeAll()

    permissionCheckTimer?.cancel()
    permissionCheckTimer = nil
  }

  deinit {
    stop()
  }

  // MARK: - Permission Monitoring

  /// Starts a periodic timer that checks if accessibility permission has been revoked.
  /// If revoked mid-session, stops the event tap and notifies via ``onPermissionRevoked``.
  private func startPermissionMonitor() {
    permissionCheckTimer?.cancel()
    let timer = DispatchSource.makeTimerSource(queue: .main)
    timer.schedule(deadline: .now() + 5.0, repeating: 5.0)
    timer.setEventHandler { [weak self] in
      guard let self, self.isRunning else { return }
      if !Self.hasAccessibilityPermission() {
        mwbError(MWBLog.input, "Accessibility permission revoked mid-session, stopping capture")
        self.stop()
        self.onPermissionRevoked?()
      }
    }
    timer.resume()
    permissionCheckTimer = timer
  }

  // MARK: - Coordinate mapping (screen -> MWB virtual desktop)

  /// Maps a Quartz screen point to MWB virtual desktop coordinates (0-65535).
  ///
  /// Both Quartz and MWB use top-left origin, so no Y-flip is needed.
  private func mapScreenToVirtual(_ point: CGPoint) -> (x: Int32, y: Int32) {
    let virtualMax = CGFloat(MWBConstants.virtualDesktopMax)
    let bounds = screenBounds

    let virtualX = Int32(((point.x - bounds.minX) / bounds.width) * virtualMax)
    let virtualY = Int32(((point.y - bounds.minY) / bounds.height) * virtualMax)

    // Clamp to valid range. Use Swift.max/min to avoid ambiguity with CGFloat.
    let clampedX = Swift.max(Int32(0), Swift.min(MWBConstants.virtualDesktopMax, virtualX))
    let clampedY = Swift.max(Int32(0), Swift.min(MWBConstants.virtualDesktopMax, virtualY))

    return (clampedX, clampedY)
  }

  // MARK: - Event dispatch

  /// Called from the C callback for every captured mouse event.
  ///
  /// Extracts position, button state, and scroll delta from the CGEvent,
  /// converts to MWB ``MouseData``, and forwards to `onMouseEvent`.
  /// Returns nil (suppress) when `crossingActive` is true.
  fileprivate func handleMouseEvent(_ event: CGEvent, type: CGEventType) -> Unmanaged<CGEvent>? {
    let location = event.location
    let (vx, vy) = mapScreenToVirtual(location)

    let mouseData: MouseData
    let wmMessage: WMMouseMessage

    switch type {
    case .mouseMoved, .leftMouseDragged, .rightMouseDragged, .otherMouseDragged:
      wmMessage = .mouseMove
      if crossingActive {
        let dx = Int32(event.getIntegerValueField(.mouseEventDeltaX))
        let dy = Int32(event.getIntegerValueField(.mouseEventDeltaY))

        // Accumulate dx, dy into virtual cursor
        let bounds = screenBounds
        let maxVirtual = CGFloat(MWBConstants.virtualDesktopMax)

        // Scale dx and dy to virtual coords
        let vdx = Int32((CGFloat(dx) / bounds.width) * maxVirtual)
        let vdy = Int32((CGFloat(dy) / bounds.height) * maxVirtual)

        virtualX += vdx
        virtualY += vdy

        // Clamp virtualX and virtualY to prevent them from growing infinitely
        // and breaking the "cross back" experience.
        virtualX = Swift.max(-1, Swift.min(MWBConstants.virtualDesktopMax + 1, virtualX))
        virtualY = Swift.max(-1, Swift.min(MWBConstants.virtualDesktopMax + 1, virtualY))

        // If using absolute coordinates, trigger cross-back based on virtual bounds.
        // If using relative coordinates, rely purely on the remote machine's edge detection (NextMachine packet).
        if !CachedSettings.moveMouseRelatively {
          let crossedBack: Bool
          switch activeCrossingEdge {
          case .right: crossedBack = virtualX < 0
          case .left: crossedBack = virtualX > MWBConstants.virtualDesktopMax
          case .bottom: crossedBack = virtualY < 0
          case .top: crossedBack = virtualY > MWBConstants.virtualDesktopMax
          }

          let hasImmunity = Date().timeIntervalSince(crossingStartTime) < 0.3

          if crossedBack && !hasImmunity {
            onVirtualBoundsExceeded?(virtualX, virtualY)
          }
        }

        // Clamp for the MouseData packet
        let clampedX = Swift.max(Int32(0), Swift.min(MWBConstants.virtualDesktopMax, virtualX))
        let clampedY = Swift.max(Int32(0), Swift.min(MWBConstants.virtualDesktopMax, virtualY))

        if CachedSettings.moveMouseRelatively {
          let mwbDx = dx + (dx < 0 ? -100000 : 100000)
          let mwbDy = dy + (dy < 0 ? -100000 : 100000)
          mouseData = MouseData(x: mwbDx, y: mwbDy, wheelDelta: 0, dwFlags: wmMessage.rawValue)
        } else {
          mouseData = MouseData(
            x: clampedX, y: clampedY, wheelDelta: 0, dwFlags: wmMessage.rawValue)
        }
      } else {
        virtualX = vx
        virtualY = vy
        if CachedSettings.moveMouseRelatively {
          let dx = Int32(event.getIntegerValueField(.mouseEventDeltaX))
          let dy = Int32(event.getIntegerValueField(.mouseEventDeltaY))
          let mwbDx = dx + (dx < 0 ? -100000 : 100000)
          let mwbDy = dy + (dy < 0 ? -100000 : 100000)
          mouseData = MouseData(x: mwbDx, y: mwbDy, wheelDelta: 0, dwFlags: wmMessage.rawValue)
        } else {
          mouseData = MouseData(x: vx, y: vy, wheelDelta: 0, dwFlags: wmMessage.rawValue)
        }
      }

    case .leftMouseDown:
      wmMessage = .lButtonDown
      mouseData = MouseData(
        x: crossingActive ? virtualX : vx, y: crossingActive ? virtualY : vy, wheelDelta: 0,
        dwFlags: wmMessage.rawValue)

    case .leftMouseUp:
      wmMessage = .lButtonUp
      mouseData = MouseData(
        x: crossingActive ? virtualX : vx, y: crossingActive ? virtualY : vy, wheelDelta: 0,
        dwFlags: wmMessage.rawValue)

    case .rightMouseDown:
      wmMessage = .rButtonDown
      mouseData = MouseData(
        x: crossingActive ? virtualX : vx, y: crossingActive ? virtualY : vy, wheelDelta: 0,
        dwFlags: wmMessage.rawValue)

    case .rightMouseUp:
      wmMessage = .rButtonUp
      mouseData = MouseData(
        x: crossingActive ? virtualX : vx, y: crossingActive ? virtualY : vy, wheelDelta: 0,
        dwFlags: wmMessage.rawValue)

    case .otherMouseDown:
      let buttonNumber = event.getIntegerValueField(.mouseEventButtonNumber)
      wmMessage = .mButtonDown
      _ = buttonNumber  // acknowledged
      mouseData = MouseData(
        x: crossingActive ? virtualX : vx, y: crossingActive ? virtualY : vy, wheelDelta: 0,
        dwFlags: wmMessage.rawValue)

    case .otherMouseUp:
      let buttonNumber = event.getIntegerValueField(.mouseEventButtonNumber)
      wmMessage = .mButtonUp
      _ = buttonNumber  // acknowledged
      mouseData = MouseData(
        x: crossingActive ? virtualX : vx, y: crossingActive ? virtualY : vy, wheelDelta: 0,
        dwFlags: wmMessage.rawValue)

    case .scrollWheel:
      let fieldDelta1 = Self.scrollDeltaField1
      let fieldDelta2 = Self.scrollDeltaField2
      let delta1 = event.getIntegerValueField(fieldDelta1)
      let delta2 = event.getIntegerValueField(fieldDelta2)
      let isContinuous = event.getIntegerValueField(.scrollWheelEventIsContinuous) != 0

      if delta2 != 0 && delta1 == 0 {
        let mwbDelta: Int32 =
          isContinuous
          ? Int32(CGFloat(delta2) * 120.0 / 3.0)
          : Int32(delta2 * 120)
        wmMessage = .mouseHWheel
        mouseData = MouseData(
          x: crossingActive ? virtualX : vx, y: crossingActive ? virtualY : vy,
          wheelDelta: mwbDelta, dwFlags: wmMessage.rawValue)
      } else {
        let mwbDelta: Int32 =
          isContinuous
          ? Int32(CGFloat(delta1) * 120.0 / 3.0)
          : Int32(delta1 * 120)
        wmMessage = .mouseWheel
        mouseData = MouseData(
          x: crossingActive ? virtualX : vx, y: crossingActive ? virtualY : vy,
          wheelDelta: mwbDelta, dwFlags: wmMessage.rawValue)
      }

    default:
      // Unknown mouse event type; pass through without forwarding.
      return Unmanaged.passUnretained(event)
    }

    // Forward to callback regardless of suppression state.
    onMouseEvent?(mouseData)
    onMousePosition?(vx, vy, location)
    lastInputTimestamp = Date()

    // Suppress the event when crossing is active.
    if crossingActive {
      return nil
    }
    return Unmanaged.passUnretained(event)
  }

  /// Whether a captured key event goes on to this Mac.
  ///
  /// While crossing, presses are swallowed — the remote machine gets them
  /// instead — but the release of a key that was delivered before always goes
  /// through: the window server only changes a key's state from events that
  /// reach it, so swallowing the release would leave the key stuck down on
  /// this Mac, turning every later keystroke into a shortcut. Keys with no
  /// Windows equivalent are never swallowed.
  ///
  /// Mouse buttons are not handled this way on purpose: letting a button-up
  /// through would end a drag that is on its way to the remote machine with a
  /// drop on this Mac's screen edge.
  static func deliversKey(crossing: Bool, releaseOfHeldKey: Bool, isMapped: Bool) -> Bool {
    !crossing || releaseOfHeldKey || !isMapped
  }

  /// Called from the C callback for every captured keyboard event.
  ///
  /// Extracts keycode, up/down state, and modifier flags from the CGEvent,
  /// converts to MWB ``KeyboardData`` via ``KeyCodeMapper``, and forwards
  /// to `onKeyboardEvent`. Returns nil (suppress) when `crossingActive` is
  /// true — except for the release of a key whose press was delivered to
  /// this Mac (see ``locallyDownKeys``).
  func handleKeyboardEvent(_ event: CGEvent, type: CGEventType) -> Unmanaged<CGEvent>? {
    let macKeycode = UInt16(event.getIntegerValueField(.keyboardEventKeycode))
    // Caps Lock arrives the same way whether it is pressed or released;
    // what tells them apart is whether its bit moved: see ``isCapsLockRelease``.
    let isRelease: Bool
    if type == .flagsChanged, macKeycode == InputInjection.capsLockKeycode {
      isRelease = Self.isCapsLockRelease(eventFlags: event.flags, capsOn: Self.capsLockIsOn())
    } else {
      isRelease = Self.isRelease(event: event, type: type, keycode: macKeycode)
    }

    // Only physical events get here — the tap's own injections are diverted
    // before — so this is the one reliable view of the Mac's keyboard.
    if type == .flagsChanged, Self.modifierSides[macKeycode] != nil {
      if isRelease {
        physicallyDownModifiers.remove(macKeycode)
      } else {
        physicallyDownModifiers.insert(macKeycode)
      }
    }

    let profile: KeyboardLayoutProfile = CachedSettings.abnt2Keyboard ? .abnt2 : .us
    let vkCode = KeyCodeMapper.macOSToVK(macOSKeycode: macKeycode, profile: profile)

    let releaseOfHeldKey = isRelease && locallyDownKeys.contains(macKeycode)
    let passesThrough = Self.deliversKey(
      crossing: crossingActive, releaseOfHeldKey: releaseOfHeldKey, isMapped: vkCode != nil)
    if passesThrough {
      if isRelease {
        locallyDownKeys.remove(macKeycode)
      } else {
        locallyDownKeys.insert(macKeycode)
      }
    }

    guard let vkCode else {
      // Unmapped key; pass through without forwarding.
      return Unmanaged.passUnretained(event)
    }

    var flags: UInt32 = 0

    // Check for extended key flag (right-side modifiers on Windows).
    let isRightModifier = isRightSideModifierKey(macKeycode: macKeycode)
    if isRightModifier {
      flags |= LLKHFFlag.extended.rawValue
    }

    // Key state: LLKHF_UP for releases, 0 for presses.
    if isRelease {
      flags |= LLKHFFlag.up.rawValue
    }

    let keyboardData = KeyboardData(vkCode: vkCode, flags: flags)

    // Forward to callback regardless of suppression state.
    onKeyboardEvent?(keyboardData)
    lastInputTimestamp = Date()

    // Suppress the event when crossing is active.
    if !passesThrough {
      return nil
    }
    return Unmanaged.passUnretained(event)
  }

  /// Whether Caps Lock is on right now.
  private static func capsLockIsOn() -> Bool {
    CGEventSource.flagsState(.combinedSessionState).contains(.maskAlphaShift)
  }

  /// Whether a Caps Lock `flagsChanged` is the release of the key.
  ///
  /// Caps Lock produces one when pressed and another one when released, and
  /// nothing in the release tells it apart: the Caps Lock bit is set in both.
  /// A press moves that bit, a release leaves it, and the event tap still
  /// sees the state from before the event (measured on macOS 26), so the two
  /// are told apart without keeping any state — and a missed event cannot
  /// turn them upside down. The reference hook reports both with the proper
  /// up flag (`LLKHF_UP`); forwarded as two presses, Windows would toggle
  /// Caps Lock twice and end up as before.
  static func isCapsLockRelease(eventFlags: CGEventFlags, capsOn: Bool) -> Bool {
    eventFlags.contains(.maskAlphaShift) == capsOn
  }

  /// Whether a captured event is the release of its key. For modifier keys,
  /// which arrive as `flagsChanged`, see ``isModifierRelease(keycode:rawFlags:)``.
  private static func isRelease(event: CGEvent, type: CGEventType, keycode: UInt16) -> Bool {
    switch type {
    case .keyUp:
      return true
    case .flagsChanged:
      return isModifierRelease(keycode: keycode, rawFlags: event.flags.rawValue)
    default:
      return false
    }
  }

  // MARK: - Own injected events

  /// Handles an event injected by our own ``InputInjection``: always passed
  /// through, never forwarded as input and never suppressed.
  ///
  /// Only the cursor position is passed on. The ``EdgeDetector`` needs it to
  /// notice the remote-controlled cursor leaving this machine, the same way a
  /// controlled Windows machine checks its own edge in Receiver.cs
  /// (`MoveToMyNeighbourIfNeeded`).
  fileprivate func handleOwnInjectedEvent(_ event: CGEvent) -> Unmanaged<CGEvent>? {
    switch event.type {
    case .mouseMoved, .leftMouseDragged, .rightMouseDragged, .otherMouseDragged:
      let location = event.location
      let (vx, vy) = mapScreenToVirtual(location)
      onMousePosition?(vx, vy, location)
    default:
      break
    }
    return Unmanaged.passUnretained(event)
  }

  // MARK: - Modifier key helpers

  /// macOS keycodes for right-side modifiers that map to Windows extended keys.
  private static let scrollDeltaField1 = CGEventField(rawValue: 11)!
  private static let scrollDeltaField2 = CGEventField(rawValue: 12)!

  private static let rightModifierKeycodes: Set<UInt16> = [
    0x3C,  // Right Shift
    0x3E,  // Right Control
    0x3D,  // Right Option (Alt)
    0x36,  // Right Command (Win)
  ]

  /// Returns true if the given macOS keycode is a right-side modifier key.
  private func isRightSideModifierKey(macKeycode: UInt16) -> Bool {
    Self.rightModifierKeycodes.contains(macKeycode)
  }

  /// For each modifier keycode: the flag bit that marks this very key as down
  /// (`mine`), the bits of both sides of the modifier (`both`) and the flag
  /// the two sides share (`any`).
  ///
  /// The first two are the device-dependent bits of NXEventFlags (Events.h:
  /// NX_DEVICE*KEYMASK) that a physical `flagsChanged` carries; the shared flag
  /// is the CGEventFlags value other apps' posted events may be limited to.
  private static let modifierSides: [UInt16: (mine: UInt64, both: UInt64, any: UInt64)] = [
    0x38: (0x0002, 0x0002 | 0x0004, CGEventFlags.maskShift.rawValue),  // Left Shift
    0x3C: (0x0004, 0x0002 | 0x0004, CGEventFlags.maskShift.rawValue),  // Right Shift
    0x3B: (0x0001, 0x0001 | 0x2000, CGEventFlags.maskControl.rawValue),  // Left Control
    0x3E: (0x2000, 0x0001 | 0x2000, CGEventFlags.maskControl.rawValue),  // Right Control
    0x3A: (0x0020, 0x0020 | 0x0040, CGEventFlags.maskAlternate.rawValue),  // Left Option
    0x3D: (0x0040, 0x0020 | 0x0040, CGEventFlags.maskAlternate.rawValue),  // Right Option
    0x37: (0x0008, 0x0008 | 0x0010, CGEventFlags.maskCommand.rawValue),  // Left Command
    0x36: (0x0010, 0x0008 | 0x0010, CGEventFlags.maskCommand.rawValue),  // Right Command
  ]

  /// Whether `rawFlags` (the raw value of `CGEventSource.flagsState`) has the
  /// per-key bit of `keycode` set, i.e. this very modifier key is down.
  ///
  /// `CGEventSource.keyState` cannot answer that: asked about Left Shift it
  /// reports Right Shift as well (measured on macOS 26), and taking that for
  /// a stuck left Shift releases the Shift the user is holding.
  static func hasModifier(_ keycode: UInt16, in rawFlags: UInt64) -> Bool {
    guard let side = modifierSides[keycode] else { return false }
    return rawFlags & side.mine != 0
  }

  /// Whether a `flagsChanged` event for `keycode` is the release of that
  /// modifier key.
  ///
  /// The shared flag alone cannot tell: releasing Left Shift while Right
  /// Shift stays down leaves it set, which would report a second press —
  /// on the remote, a Shift that never gets released. A physical event carries
  /// a bit per key instead, and that is what decides; a posted event without
  /// those bits falls back to the shared flag.
  static func isModifierRelease(keycode: UInt16, rawFlags: UInt64) -> Bool {
    guard let side = modifierSides[keycode] else {
      // Fn has no flag of its own and is not tracked, so it never counts
      // as a release; Caps Lock is decided by ``isCapsLockRelease``.
      return false
    }
    if rawFlags & side.both != 0 {
      return rawFlags & side.mine == 0
    }
    return rawFlags & side.any == 0
  }

  /// Called right after the tap was re-enabled: events that passed while it
  /// was disabled were not tracked, so every modifier down right now counts as
  /// pressed here and will get its release through.
  fileprivate func noteTapReenabled() {
    for keycode in Self.modifierSides.keys where CGEventSource.keyState(.hidSystemState, key: keycode) {
      locallyDownKeys.insert(keycode)
    }
  }
}

// MARK: - C callback bridge

/// Global reference to the active InputCapture instance, used by the C
/// callback function pointer. This is the standard pattern for bridging
/// CGEventTap callbacks into Swift.
///
/// - Warning: Only one InputCapture instance should be active at a time.
///           The `start()` / `stop()` methods manage this reference.
///
/// Thread safety: All access occurs on the main thread / main run loop.
/// - `start()` and `stop()` are main-thread-only
/// - The CGEventTap callback fires on the main run loop
nonisolated(unsafe) private weak var inputCaptureBridge: InputCapture?

/// C callback for CGEventTapCreate. Routes events to the current
/// ``InputCapture`` instance based on `inputCaptureBridge`.
private func eventTapCallback(
  _ proxy: CGEventTapProxy,
  _ type: CGEventType,
  _ event: CGEvent,
  _ userInfo: UnsafeMutableRawPointer?
) -> Unmanaged<CGEvent>? {
  // Let system-defined events (tap enable/disable, etc.) pass through.
  if type == .tapDisabledByTimeout || type == .tapDisabledByUserInput {
    // Re-enable the tap if it was disabled by timeout.
    if type == .tapDisabledByTimeout {
      if let tap = inputCaptureBridge?.eventTap {
        CGEvent.tapEnable(tap: tap, enable: true)
      }
    }
    inputCaptureBridge?.noteTapReenabled()
    return Unmanaged.passUnretained(event)
  }

  guard let capture = inputCaptureBridge else {
    return Unmanaged.passUnretained(event)
  }

  // Events injected by our own InputInjection (remote input). They pass
  // through this tap because both live at the HID level, but they are not
  // local input: forwarding them would echo remote keystrokes back to the
  // remote machine, and suppressing them would drop key-ups, leaving keys
  // stuck down. PowerToys filters its own injected input the same way
  // (InputHook.RealData).
  if InputInjection.isOwnInjectedEvent(event) {
    return capture.handleOwnInjectedEvent(event)
  }

  // Route to the appropriate handler based on event type.
  switch type {
  case .mouseMoved, .leftMouseDragged, .rightMouseDragged, .otherMouseDragged,
    .leftMouseDown, .leftMouseUp,
    .rightMouseDown, .rightMouseUp,
    .otherMouseDown, .otherMouseUp,
    .scrollWheel:
    return capture.handleMouseEvent(event, type: type)

  case .keyDown, .keyUp, .flagsChanged:
    return capture.handleKeyboardEvent(event, type: type)

  default:
    return Unmanaged.passUnretained(event)
  }
}

extension NSScreen {
  static var fullDesktopBounds: CGRect {
    ScreenInfo.virtualDesktopBounds
  }
}
