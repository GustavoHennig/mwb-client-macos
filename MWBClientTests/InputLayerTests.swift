import XCTest
@testable import MWBClient

final class InputLayerTests: XCTestCase {
    func testMouseRelativeOffsetDecoding() {
        let threshold: Int32 = 100_000
        
        func extract(_ val: Int32) -> Int32 {
            return val >= 0 ? val - threshold : val + threshold
        }
        
        XCTAssertEqual(extract(100005), 5)
        XCTAssertEqual(extract(-99995), 5)
        XCTAssertEqual(extract(100000), 0)
        XCTAssertEqual(extract(-100000), 0)
    }
    
    func testAbsoluteCoordinateScaling() {
        let injection = InputInjection()
        injection.screenBoundsProvider = { CGRect(x: 0, y: 0, width: 1920, height: 1080) }

        let p = injection.mapVirtualToScreen(x: 32767, y: 32767)
        XCTAssertEqual(p.x, 960, accuracy: 1.0, "Absolute coordinates must be scaled from 65535 space.")
    }

    // MARK: - KeyCodeMapper (ABNT2 support)

    func testABNT2SlashKeyInjection() {
        // Windows ABNT2 keyboards report the "/ ?" key as VK_ABNT_C1 (0xC1 = 193).
        // The macOS keycode is resolved from the active layout: Apple's
        // "Brasileiro – ABNT2" places "/ ?" at 0x5E and "; :" at 0x2C, while
        // US ANSI/Brazilian-Pro place "/ ?" at 0x2C — hardcoding either value
        // breaks the other layout.
        let keys = KeyCodeMapper.abnt2LayoutKeys()
        XCTAssertEqual(KeyCodeMapper.vkToMacOS(vkCode: 0xC1), keys.slash)
        // The ABNT2 numpad decimal (VK_ABNT_C2) is layout-independent.
        XCTAssertEqual(KeyCodeMapper.vkToMacOS(vkCode: 0xC2), 0x41)
        // The US slash key keeps its original mapping to the same macOS key.
        XCTAssertEqual(KeyCodeMapper.vkToMacOS(vkCode: 0xBF), 0x2C)
    }

    func testABNT2BackslashInjectionFollowsProfile() {
        // kbdbr (Windows Brazilian ABNT2) reports the "\ |" key as VK_OEM_102
        // (0xE2) — not VK_OEM_5 as on US ANSI. Generic ISO layouts use
        // VK_OEM_102 for "< >", which stays unmapped. The target keycode is
        // resolved from the active layout: "Brasileiro – ABNT2" places "\"
        // at 0x0A (ISO section), while US ANSI, plain "Brasileiro" and
        // "Brasileiro – Pro" place it at 0x2A.
        XCTAssertNil(KeyCodeMapper.vkToMacOS(vkCode: 0xE2, profile: .us))
        XCTAssertEqual(
            KeyCodeMapper.vkToMacOS(vkCode: 0xE2, profile: .abnt2),
            KeyCodeMapper.abnt2LayoutKeys().backslash)
    }

    func testMinusKeyInjection() {
        // VK_OEM_MINUS must reach kVK_ANSI_Minus (0x1B) in every profile:
        // the previous 0x0A target is the ISO section key, which types
        // "\" on ABNT2/Pro and "§" on US ANSI.
        XCTAssertEqual(KeyCodeMapper.vkToMacOS(vkCode: 0xBD), 0x1B)
        XCTAssertEqual(KeyCodeMapper.vkToMacOS(vkCode: 0xBD, profile: .abnt2), 0x1B)
        // The reverse map revives Mac "-" capture, previously dropped.
        XCTAssertEqual(KeyCodeMapper.macOSToVK(macOSKeycode: 0x1B, profile: .us), 0xBD)
        XCTAssertEqual(KeyCodeMapper.macOSToVK(macOSKeycode: 0x1B, profile: .abnt2), 0xBD)
    }

    func testABNT2BracketAndBackslashVKSemantics() {
        // On kbdbr, VK_OEM_5 (0xDC) is "] }" and VK_OEM_102 (0xE2) is "\ |".
        // The static 0xDC -> 0x2A mapping stays correct in both worlds:
        // 0x2A types "\ |" on US ANSI and "] }" on Apple's ABNT2 layouts.
        XCTAssertEqual(KeyCodeMapper.vkToMacOS(vkCode: 0xDC, profile: .us), 0x2A)
        XCTAssertEqual(KeyCodeMapper.macOSToVK(macOSKeycode: 0x2A, profile: .us), 0xDC)
        // Under the ABNT2 profile the backslash keycode captures as
        // VK_OEM_102, which the ABNT2 receiver maps back to "\".
        let backslash = KeyCodeMapper.abnt2LayoutKeys().backslash
        XCTAssertEqual(KeyCodeMapper.macOSToVK(macOSKeycode: backslash, profile: .abnt2), 0xE2)
    }

    func testCaptureDirectionRespectsLayoutProfile() {
        // Mac -> Windows must send VK_ABNT_C1 to an ABNT2 machine, because
        // MapVirtualKey(VK_OEM_2) does not resolve on the ABNT2 layout.
        XCTAssertEqual(KeyCodeMapper.macOSToVK(macOSKeycode: 0x2C, profile: .us), 0xBF)
        XCTAssertEqual(
            KeyCodeMapper.macOSToVK(
                macOSKeycode: KeyCodeMapper.abnt2LayoutKeys().slash, profile: .abnt2),
            0xC1)

        XCTAssertEqual(KeyCodeMapper.macOSToVK(macOSKeycode: 0x41, profile: .us), 0x6E)
        XCTAssertEqual(KeyCodeMapper.macOSToVK(macOSKeycode: 0x41, profile: .abnt2), 0xC2)
    }

    func testReverseMapIsDeterministicForCollidingKeys() {
        // Several VK codes share a macOS keycode; the captured VK must be fixed
        // instead of depending on dictionary iteration order.
        XCTAssertEqual(KeyCodeMapper.macOSToVK(macOSKeycode: 0x38), 0x10) // Left Shift
        XCTAssertEqual(KeyCodeMapper.macOSToVK(macOSKeycode: 0x3A), 0xA4) // Option -> Alt
    }

    // MARK: - KeyCodeMapper (modifier keys)

    func testControlMapsToControlNotOption() {
        // Regression: VK_CONTROL/VK_LCONTROL used to map to 0x3A (Option), so
        // Windows Ctrl was injected as macOS Option and Control was never sent.
        // 0x3A is Option; Control is 0x3B (left) / 0x3E (right).
        XCTAssertEqual(KeyCodeMapper.vkToMacOS(vkCode: 0x11), 0x3B) // VK_CONTROL
        XCTAssertEqual(KeyCodeMapper.vkToMacOS(vkCode: 0xA2), 0x3B) // VK_LCONTROL
        XCTAssertEqual(KeyCodeMapper.vkToMacOS(vkCode: 0xA3), 0x3E) // VK_RCONTROL
        // Alt/Menu maps to Option, not Control.
        XCTAssertEqual(KeyCodeMapper.vkToMacOS(vkCode: 0x12), 0x3A) // VK_MENU
        XCTAssertEqual(KeyCodeMapper.vkToMacOS(vkCode: 0xA4), 0x3A) // VK_LMENU
        XCTAssertEqual(KeyCodeMapper.vkToMacOS(vkCode: 0xA5), 0x3D) // VK_RMENU
        // Shift and Command keep their keycodes.
        XCTAssertEqual(KeyCodeMapper.vkToMacOS(vkCode: 0x10), 0x38) // VK_SHIFT
        XCTAssertEqual(KeyCodeMapper.vkToMacOS(vkCode: 0x5B), 0x37) // VK_LWIN -> Command
        XCTAssertEqual(KeyCodeMapper.vkToMacOS(vkCode: 0x5C), 0x36) // VK_RWIN -> Right Command
    }

    func testModifierReverseCaptureIsDeterministic() {
        // Left Control (0x3B) is shared by VK_CONTROL and VK_LCONTROL in the
        // forward map; the captured VK must be fixed (VK_LCONTROL) instead of
        // depending on dictionary iteration order.
        XCTAssertEqual(KeyCodeMapper.macOSToVK(macOSKeycode: 0x3B), 0xA2) // -> VK_LCONTROL
        XCTAssertEqual(KeyCodeMapper.macOSToVK(macOSKeycode: 0x3E), 0xA3) // -> VK_RCONTROL
        XCTAssertEqual(KeyCodeMapper.macOSToVK(macOSKeycode: 0x3A), 0xA4) // -> VK_LMENU (Alt)
        XCTAssertEqual(KeyCodeMapper.macOSToVK(macOSKeycode: 0x3D), 0xA5) // -> VK_RMENU
        XCTAssertEqual(KeyCodeMapper.macOSToVK(macOSKeycode: 0x37), 0x5B) // -> VK_LWIN
        XCTAssertEqual(KeyCodeMapper.macOSToVK(macOSKeycode: 0x36), 0x5C) // -> VK_RWIN
    }

    func testModifierRoundTrip() throws {
        // Specific-side modifier VKs must survive a Windows -> Mac -> Windows
        // round trip. VK_CONTROL (0x11) and VK_LSHIFT (0xA0) are excluded on
        // purpose: they inject a left-side keycode shared with the generic VK
        // (0x3B / 0x38), and the reverse capture deterministically resolves
        // that keycode to VK_LCONTROL / VK_SHIFT — an intentional asymmetry.
        let vkCodes: [UInt16] = [0xA1, 0xA2, 0xA3, 0xA4, 0xA5, 0x5B, 0x5C]
        for vk in vkCodes {
            let mac = try XCTUnwrap(KeyCodeMapper.vkToMacOS(vkCode: vk), "VK \(vk) must be mapped")
            XCTAssertEqual(
                KeyCodeMapper.macOSToVK(macOSKeycode: mac), vk,
                "Round trip failed for VK \(vk) (macOS keycode \(mac))")
        }
    }

    // MARK: - Own injected events

    /// InputCapture's active HID tap sees everything InputInjection posts, so it
    /// must be able to tell its own output from local input (PowerToys does the
    /// same with `InputHook.RealData` / `LLKHF_INJECTED`). Creates events only;
    /// nothing is posted.
    func testOwnInjectedEventsAreRecognized() throws {
        let tagged = try XCTUnwrap(CGEvent(keyboardEventSource: nil, virtualKey: 0x00, keyDown: true))
        tagged.setIntegerValueField(.eventSourceUserData, value: InputInjection.injectedEventTag)
        XCTAssertTrue(InputInjection.isOwnInjectedEvent(tagged), "The tag identifies our events")

        let untagged = try XCTUnwrap(
            CGEvent(mouseEventSource: nil, mouseType: .leftMouseUp, mouseCursorPosition: .zero, mouseButton: .left))
        XCTAssertTrue(
            InputInjection.isOwnInjectedEvent(untagged),
            "Anything this process posts is still recognized through its process ID")
    }

    // MARK: - Local keys during a crossing

    /// While the cursor is on the remote machine, InputCapture's tap swallows
    /// local presses but has to let through the release of any key it let
    /// through before: the window server only changes a key's state from
    /// events that reach it, so a swallowed release leaves the modifier down
    /// on the Mac — and every later keystroke turns into a shortcut.
    func testModifierReleaseIsReadFromThePerKeyBits() {
        // A physical flagsChanged carries one bit per modifier key
        // (NX_DEVICE*KEYMASK); the shared flag cannot tell the sides apart.
        let shift = CGEventFlags.maskShift.rawValue
        let leftShift: UInt64 = 0x0002
        let rightShift: UInt64 = 0x0004

        XCTAssertFalse(InputCapture.isModifierRelease(keycode: 0x38, rawFlags: shift | leftShift), "Left Shift pressed")
        XCTAssertTrue(InputCapture.isModifierRelease(keycode: 0x38, rawFlags: 0), "Left Shift released")

        // Left released while Right stays down: the shared flag is still set.
        XCTAssertTrue(InputCapture.isModifierRelease(keycode: 0x38, rawFlags: shift | rightShift))
        XCTAssertFalse(InputCapture.isModifierRelease(keycode: 0x3C, rawFlags: shift | rightShift))
        XCTAssertTrue(
            InputCapture.isModifierRelease(keycode: 0x3C, rawFlags: shift | leftShift),
            "Right Shift released while Left stays down")

        XCTAssertFalse(
            InputCapture.isModifierRelease(keycode: 0x3E, rawFlags: CGEventFlags.maskControl.rawValue | 0x2000))
        XCTAssertTrue(
            InputCapture.isModifierRelease(keycode: 0x3B, rawFlags: CGEventFlags.maskControl.rawValue | 0x2000))
        XCTAssertFalse(
            InputCapture.isModifierRelease(keycode: 0x3A, rawFlags: CGEventFlags.maskAlternate.rawValue | 0x0020))
        XCTAssertTrue(
            InputCapture.isModifierRelease(keycode: 0x3D, rawFlags: CGEventFlags.maskAlternate.rawValue | 0x0020))
        XCTAssertFalse(
            InputCapture.isModifierRelease(keycode: 0x37, rawFlags: CGEventFlags.maskCommand.rawValue | 0x0008))
        XCTAssertTrue(
            InputCapture.isModifierRelease(keycode: 0x36, rawFlags: CGEventFlags.maskCommand.rawValue | 0x0008))

        // Events other apps post may carry the shared flag only.
        XCTAssertFalse(InputCapture.isModifierRelease(keycode: 0x3C, rawFlags: shift))
        XCTAssertTrue(InputCapture.isModifierRelease(keycode: 0x3C, rawFlags: 0))

        // Caps Lock and Fn are not tracked, and neither is a plain key.
        for keycode: UInt16 in [0x39, 0x3F, 0x00] {
            XCTAssertFalse(InputCapture.isModifierRelease(keycode: keycode, rawFlags: 0))
            XCTAssertFalse(InputCapture.isModifierRelease(keycode: keycode, rawFlags: shift))
        }
    }

    /// The rule itself: while crossing, presses are swallowed, the release of
    /// a key delivered before never is.
    func testCrossingSwallowsPressesButNeverTheReleaseOfDeliveredKeys() {
        XCTAssertTrue(InputCapture.deliversKey(crossing: false, releaseOfHeldKey: false, isMapped: true), "Press, not crossing")
        XCTAssertTrue(InputCapture.deliversKey(crossing: false, releaseOfHeldKey: true, isMapped: true), "Release, not crossing")

        XCTAssertFalse(
            InputCapture.deliversKey(crossing: true, releaseOfHeldKey: false, isMapped: true),
            "A press during the crossing, or the release of one, belongs to the remote machine")
        XCTAssertTrue(
            InputCapture.deliversKey(crossing: true, releaseOfHeldKey: true, isMapped: true),
            "The release of a key pressed before crossing must reach this Mac")
        XCTAssertTrue(
            InputCapture.deliversKey(crossing: true, releaseOfHeldKey: false, isMapped: false),
            "Keys with no Windows equivalent are never swallowed")
    }

    /// Collects what the capture forwards; the callback is `@Sendable`.
    private final class Forwarded: @unchecked Sendable {
        var packets = [KeyboardData]()
    }

    /// The whole sequence on the real decision path, with synthetic events: no
    /// event tap, nothing posted.
    func testCommandHeldAcrossACrossingIsReleasedOnTheMac() throws {
        let capture = InputCapture()
        let forwarded = Forwarded()
        capture.onKeyboardEvent = { forwarded.packets.append($0) }

        func send(_ type: CGEventType, _ keycode: CGKeyCode, flags: CGEventFlags) throws -> Bool {
            let event = try XCTUnwrap(CGEvent(keyboardEventSource: nil, virtualKey: keycode, keyDown: true))
            event.flags = flags
            return capture.handleKeyboardEvent(event, type: type) != nil
        }

        let commandDown = CGEventFlags(rawValue: CGEventFlags.maskCommand.rawValue | 0x0008)
        let keyUp = LLKHFFlag.up.rawValue

        // ⌘ is held when the cursor leaves the Mac.
        XCTAssertTrue(try send(.flagsChanged, 0x37, flags: commandDown))
        capture.crossingActive = true

        // Keys pressed over there stay entirely on the remote machine.
        XCTAssertFalse(try send(.keyDown, 0x00, flags: []), "\"a\" pressed while crossing")
        XCTAssertFalse(try send(.keyUp, 0x00, flags: []), "\"a\" released while crossing")

        // ⌘ released: this Mac has to see it, or ⌘ stays down for good.
        XCTAssertTrue(try send(.flagsChanged, 0x37, flags: []), "Release of a key pressed before crossing")

        // A ⌘ pressed during the crossing is none of this Mac's business.
        XCTAssertFalse(try send(.flagsChanged, 0x37, flags: commandDown))
        XCTAssertFalse(try send(.flagsChanged, 0x37, flags: []))

        // Everything was still forwarded: ⌘ down, "a" down/up, ⌘ up, ⌘ down/up.
        XCTAssertEqual(forwarded.packets.map(\.vkCode), [0x5B, 0x41, 0x41, 0x5B, 0x5B, 0x5B])
        XCTAssertEqual(forwarded.packets.map(\.flags), [0, 0, keyUp, keyUp, 0, keyUp])
    }

    /// Windows repeats a held key — modifier keys included — and PowerToys
    /// forwards every repeat, so a key that stops being repeated was
    /// abandoned: its key-up never got through (Win+L, a UAC prompt, sleep).
    func testAbandonedKeysAreJudgedOneKeyAtATime() {
        let now = Date()
        let repeated = now.addingTimeInterval(-1)
        let abandoned = now.addingTimeInterval(-4)

        XCTAssertEqual(
            InputInjection.abandonedKeys(in: [0x3B: abandoned, 0x00: repeated], now: now, timeout: 3),
            [0x3B],
            "Typing other keys does not keep a lost key alive")
        XCTAssertEqual(
            InputInjection.abandonedKeys(in: [0x3B: repeated, 0x00: repeated], now: now, timeout: 3), [])
        XCTAssertEqual(InputInjection.abandonedKeys(in: [:], now: now, timeout: 3), [])
    }

    /// Runs the real release logic with nothing posted: the poster is replaced
    /// and so is the capture tap's view of the physical keyboard.
    func testRemoteHeldKeysAreReleasedExactly() throws {
        final class Held: @unchecked Sendable { var down = Set<UInt16>() }
        let physicallyDown = Held()
        let injection = InputInjection { physicallyDown.down.contains($0) }
        var posted = [UInt16]()
        injection.eventPoster = { event in
            if event.type == .keyDown || event.type == .keyUp || event.type == .flagsChanged {
                posted.append(UInt16(event.getIntegerValueField(.keyboardEventKeycode)))
            }
        }

        // Windows holds Shift and presses "a": the two injected keys are
        // released, plus every modifier nobody is holding — the right Shift
        // too, although its left side is the one being held.
        injection.injectKeyboard(KeyboardData(vkCode: 0xA0, flags: 0))  // VK_LSHIFT
        injection.injectKeyboard(KeyboardData(vkCode: 0x41, flags: 0))  // A
        posted.removeAll()
        injection.releaseInjectedKeys()

        XCTAssertEqual(
            Set(posted), [0x38, 0x3C, 0x00, 0x3B, 0x3E, 0x3A, 0x3D, 0x37, 0x36],
            "\"a\" and both sides of Shift, Control, Option and Command")
        XCTAssertEqual(posted.count, 9, "Each key is released once")
        XCTAssertFalse(posted.contains(0x3F), "A lone Fn key-up can be taken for a tap of the Globe key")

        // A modifier the user is holding on this Mac is left alone, unless the
        // caller asks for a clean start.
        physicallyDown.down = [0x37]
        posted.removeAll()
        injection.releaseInjectedKeys()
        XCTAssertEqual(Set(posted), [0x38, 0x3C, 0x3B, 0x3E, 0x3A, 0x3D, 0x36], "Left Command is being held")
        posted.removeAll()
        injection.releaseInjectedKeys(includingPhysicallyHeld: true)
        XCTAssertEqual(Set(posted), [0x38, 0x3C, 0x3B, 0x3E, 0x3A, 0x3D, 0x37, 0x36])

        // A key the remote stopped repeating is abandoned even though the
        // user went on typing.
        injection.abandonedKeyTimeout = 0.2
        injection.injectKeyboard(KeyboardData(vkCode: 0x11, flags: 0))  // VK_CONTROL
        Thread.sleep(forTimeInterval: 0.6)
        injection.injectKeyboard(KeyboardData(vkCode: 0x42, flags: 0))  // B
        posted.removeAll()
        XCTAssertEqual(injection.releaseAbandonedKeys(), ["Left Control"])
        XCTAssertEqual(posted, [0x3B])
        XCTAssertEqual(injection.releaseAbandonedKeys(), [], "Nothing else was abandoned")
    }

    /// What the user is physically holding comes from the capture tap, not
    /// from `keyState`, which reports injected keys just the same.
    func testPhysicalModifiersAreReadFromTheTap() throws {
        let capture = InputCapture()

        func send(_ flags: CGEventFlags, _ keycode: CGKeyCode) throws {
            let event = try XCTUnwrap(CGEvent(keyboardEventSource: nil, virtualKey: keycode, keyDown: true))
            event.flags = flags
            _ = capture.handleKeyboardEvent(event, type: .flagsChanged)
        }

        XCTAssertFalse(capture.isPhysicallyHeld(0x37), "Nothing was pressed since the tap started")
        try send(CGEventFlags(rawValue: CGEventFlags.maskCommand.rawValue | 0x0008), 0x37)
        XCTAssertTrue(capture.isPhysicallyHeld(0x37), "Left ⌘ pressed")
        try send([], 0x37)
        XCTAssertFalse(capture.isPhysicallyHeld(0x37), "Left ⌘ released")
        try send(CGEventFlags(rawValue: CGEventFlags.maskCommand.rawValue | 0x0010), 0x36)
        XCTAssertTrue(capture.isPhysicallyHeld(0x36), "Right ⌘ pressed")
        XCTAssertFalse(capture.isPhysicallyHeld(0x37), "The per-key bits keep the sides apart")
    }

    /// `CGEventSource.keyState` reports Right Shift when asked about Left
    /// Shift (measured on macOS 26), so the stuck-modifier check goes by the
    /// per-key bits — or it releases the very Shift the user is holding.
    func testModifierStateIsReadFromThePerKeyBits() {
        let rightShift = CGEventFlags.maskShift.rawValue | (0x0004 as UInt64)
        XCTAssertTrue(InputCapture.hasModifier(0x3C, in: rightShift))
        XCTAssertFalse(InputCapture.hasModifier(0x38, in: rightShift), "Right Shift is not a stuck Left Shift")

        let leftCommand = CGEventFlags.maskCommand.rawValue | (0x0008 as UInt64)
        XCTAssertTrue(InputCapture.hasModifier(0x37, in: leftCommand))
        XCTAssertFalse(InputCapture.hasModifier(0x36, in: leftCommand))

        XCTAssertFalse(InputCapture.hasModifier(0x39, in: CGEventFlags.maskAlphaShift.rawValue), "Caps Lock is not tracked")
    }

    // MARK: - Caps Lock

    /// Caps Lock reaches macOS as a `flagsChanged` on press and another one
    /// on release, and the session takes the state from the Caps Lock bit in
    /// the event. Left alone, the release undid the press (measured on macOS
    /// 26), so each posted event states the result: a press flips, a release
    /// keeps.
    func testPostedCapsLockPressFlipsAndReleaseKeeps() {
        XCTAssertTrue(InputInjection.capsLockOn(pressing: true, capsOn: false))
        XCTAssertTrue(InputInjection.capsLockOn(pressing: false, capsOn: true))
        XCTAssertFalse(InputInjection.capsLockOn(pressing: true, capsOn: true))
        XCTAssertFalse(InputInjection.capsLockOn(pressing: false, capsOn: false))

        final class Poster: @unchecked Sendable { var flags = CGEventFlags() }
        let poster = Poster()
        let injection = InputInjection()
        injection.eventPoster = { poster.flags = $0.flags }
        let on = CGEventSource.flagsState(.combinedSessionState).contains(.maskAlphaShift)

        injection.injectKeyboard(KeyboardData(vkCode: 0x14, flags: 0))  // VK_CAPITAL
        XCTAssertEqual(poster.flags.contains(.maskAlphaShift), !on, "The press states the state it flips to")

        injection.injectKeyboard(KeyboardData(vkCode: 0x14, flags: 0x80))
        XCTAssertEqual(poster.flags.contains(.maskAlphaShift), on, "The release keeps the state it found")
    }

    /// The same key the other way around: a press moves the Caps Lock bit, a
    /// release leaves it, and the tap still sees the state from before the
    /// event. Forwarded as two presses, Windows would toggle twice.
    func testCapturedCapsLockPressAndReleaseAreToldApart() throws {
        XCTAssertFalse(InputCapture.isCapsLockRelease(eventFlags: [], capsOn: true), "The bit moved: a press")
        XCTAssertFalse(InputCapture.isCapsLockRelease(eventFlags: [.maskAlphaShift], capsOn: false))
        XCTAssertTrue(InputCapture.isCapsLockRelease(eventFlags: [], capsOn: false), "The bit stayed: a release")
        XCTAssertTrue(InputCapture.isCapsLockRelease(eventFlags: [.maskAlphaShift], capsOn: true))

        let capture = InputCapture()
        final class Forwarded: @unchecked Sendable { var flags = [UInt32]() }
        let forwarded = Forwarded()
        capture.onKeyboardEvent = { forwarded.flags.append($0.flags) }

        let on = CGEventSource.flagsState(.combinedSessionState).contains(.maskAlphaShift)
        var eventFlags = CGEventFlags([.maskNonCoalesced])
        if !on { eventFlags.insert(.maskAlphaShift) }
        for _ in 0..<2 {
            let event = try XCTUnwrap(CGEvent(keyboardEventSource: nil, virtualKey: 0x39, keyDown: true))
            event.flags = eventFlags
            _ = capture.handleKeyboardEvent(event, type: .flagsChanged)
        }

        XCTAssertEqual(forwarded.flags, [0, UInt32(LLKHFFlag.up.rawValue)], "VK_CAPITAL down, then up")
    }

    // MARK: - Class flags on posted keys

    /// Creating a key event marks the function, navigation and arrow keys with
    /// the Fn modifier and the keypad keys with the numeric-pad one. A
    /// physical key takes the flag away again when released; a posted one
    /// does not, and macOS keeps it in the session state — the next modifier
    /// makes the Fn key itself count as held, and letters turn into Globe-key
    /// shortcuts: dictation, the emoji picker (measured on macOS 26).
    func testPostedKeysCarryOnlyTheFlagsThatAreTheirs() {
        var flags = CGEventFlags([.maskNonCoalesced, .maskSecondaryFn, .maskAlphaShift])
        XCTAssertEqual(InputInjection.flagsForInjection(flags, keycode: 0x75), [.maskNonCoalesced, .maskAlphaShift], "Forward Delete")
        XCTAssertEqual(InputInjection.flagsForInjection(flags, keycode: 0x4F), [.maskNonCoalesced, .maskAlphaShift], "F18")

        // An arrow is still a numeric-pad key.
        XCTAssertEqual(
            InputInjection.flagsForInjection(flags, keycode: 0x7B),
            [.maskNonCoalesced, .maskNumericPad, .maskAlphaShift])

        // A letter does not inherit what the previous key left behind; a
        // keypad key keeps its own flag.
        flags = [.maskNonCoalesced, .maskSecondaryFn, .maskNumericPad, .maskCommand]
        XCTAssertEqual(InputInjection.flagsForInjection(flags, keycode: 0x00), [.maskNonCoalesced, .maskCommand])
        XCTAssertEqual(
            InputInjection.flagsForInjection(flags, keycode: 0x55),
            [.maskNonCoalesced, .maskNumericPad, .maskCommand])

        // The modifiers in hold are never touched.
        let held = CGEventFlags([.maskNonCoalesced, .maskShift, .maskControl, .maskAlternate, .maskCommand, .maskAlphaShift])
        XCTAssertEqual(InputInjection.flagsForInjection(held, keycode: 0x0E), held)
    }

    /// The same on the events the client really builds. Creates events only;
    /// the poster is replaced, so nothing reaches the system.
    func testInjectedKeyEventsComeOutWithoutTheFnFlag() throws {
        final class Poster: @unchecked Sendable { var events = [CGEvent]() }
        let poster = Poster()
        let injection = InputInjection()
        injection.eventPoster = { poster.events.append($0) }

        func flags(of vkCode: UInt16) throws -> CGEventFlags {
            poster.events.removeAll()
            injection.injectKeyboard(KeyboardData(vkCode: vkCode, flags: 0))
            return try XCTUnwrap(poster.events.last).flags
        }

        XCTAssertFalse(try flags(of: 0x25).contains(.maskSecondaryFn), "Left arrow")
        XCTAssertTrue(try flags(of: 0x25).contains(.maskNumericPad), "Still a numeric-pad key")
        XCTAssertFalse(try flags(of: 0x24).contains(.maskSecondaryFn), "Home")
        XCTAssertFalse(try flags(of: 0x2E).contains(.maskSecondaryFn), "Forward Delete")
        XCTAssertFalse(try flags(of: 0x41).contains(.maskNumericPad), "A letter does not inherit the previous key's flag")
        XCTAssertTrue(try flags(of: 0x65).contains(.maskNumericPad), "Keypad 5 keeps its own flag")
    }

    /// The pieces the stuck-modifier watchdog is made of.
    func testHeldAndStuckModifiers() throws {
        final class Posted: @unchecked Sendable { var keycodes = [UInt16]() }
        let posted = Posted()
        let injection = InputInjection()
        injection.eventPoster = { event in
            if event.type == .keyDown || event.type == .keyUp || event.type == .flagsChanged {
                posted.keycodes.append(UInt16(event.getIntegerValueField(.keyboardEventKeycode)))
            }
        }

        XCTAssertFalse(injection.isHolding(0x37))
        injection.injectKeyboard(KeyboardData(vkCode: 0x5B, flags: 0))  // VK_LWIN
        XCTAssertTrue(injection.isHolding(0x37), "The remote put ⌘ down")
        injection.injectKeyboard(KeyboardData(vkCode: 0x5B, flags: 0x80))
        XCTAssertFalse(injection.isHolding(0x37), "And released it")

        posted.keycodes.removeAll()
        injection.releaseStuckModifier(0x37)
        XCTAssertEqual(posted.keycodes, [0x37], "One key-up, for that modifier only")
    }

    func testRoundTripCommonKeys() throws {
        let vkCodes: [UInt16] = [0x41, 0x5A, 0x30, 0x0D, 0x20, 0xBF, 0xBD, 0x6E]
        for vk in vkCodes {
            let mac = try XCTUnwrap(KeyCodeMapper.vkToMacOS(vkCode: vk), "VK \(vk) must be mapped")
            XCTAssertEqual(
                KeyCodeMapper.macOSToVK(macOSKeycode: mac), vk,
                "Round trip failed for VK \(vk) (macOS keycode \(mac))")
        }
    }
}
