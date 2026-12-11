import XCTest
@testable import MWBClient

final class ProtocolCompatibilityTests: XCTestCase {

    // MARK: - Input dedup (PowerToys Receiver.PreProcess / Common.SkSend)

    private let windows = MachineID(rawValue: 1)
    private let otherMachine = MachineID(rawValue: 2)

    /// PowerToys numbers every packet from one increasing counter
    /// (`Common.SkSend`: `data.Id = Interlocked.Increment(ref Package.PackageID)`)
    /// and sends input on every socket to the target, so each packet reaches us
    /// twice. `accept` returns true for a packet that has to be dispatched.
    func testStaleInputReplayIsDroppedEvenAfterTheRingForgotIt() {
        let dedup = PackageDeduplicator()
        let now = Date()

        // The reference receiver only remembers the last 50 IDs
        // (Receiver.cs: QUEUE_SIZE = 50), so id 120 has fallen out of the ring
        // — the sequence check is what still recognizes the replay.
        for id: UInt32 in 100..<200 {
            XCTAssertTrue(dedup.accept(id, src: windows, isInput: true, now: now))
        }
        XCTAssertFalse(
            dedup.accept(150, src: windows, isInput: true, now: now), "The ring still remembers a recent ID")

        // A late copy of 120 coming in through the lagging session would look
        // like a new packet; injected again, a key-down would outlive its key-up.
        XCTAssertFalse(dedup.accept(120, src: windows, isInput: true, now: now))
        XCTAssertEqual(dedup.takeStaleDropCount(), 1, "Dropped by the sequence check, not by the ring")
        XCTAssertEqual(dedup.takeStaleDropCount(), 0, "The counter is reset once read")
        XCTAssertTrue(dedup.accept(200, src: windows, isInput: true, now: now), "Newer packets keep flowing")
    }

    func testInOrderInputIsNeverDropped() {
        let dedup = PackageDeduplicator()
        let now = Date()

        for id: UInt32 in 100..<200 {
            XCTAssertTrue(dedup.accept(id, src: windows, isInput: true, now: now), "id \(id)")
        }
        XCTAssertFalse(dedup.accept(199, src: windows, isInput: true, now: now), "The same ID twice is a replay")
    }

    /// A lagging session can deliver a copy seconds late: a replay is dropped
    /// no matter how late it is.
    func testReplayIsDroppedNoMatterHowLate() {
        let dedup = PackageDeduplicator()
        let now = Date()

        XCTAssertTrue(dedup.accept(5000, src: windows, isInput: true, now: now))
        XCTAssertFalse(dedup.accept(4999, src: windows, isInput: true, now: now.addingTimeInterval(10)))
    }

    /// Only input packets are subject to the sequence check: a heartbeat that
    /// carries an older ID is none of its business.
    func testSequenceCheckAppliesToInputOnly() {
        let dedup = PackageDeduplicator()
        let now = Date()

        XCTAssertTrue(dedup.accept(5000, src: windows, isInput: true, now: now))
        XCTAssertTrue(dedup.accept(4999, src: windows, isInput: false, now: now))
    }

    /// Restarting PowerToys always means a new connection, and the sequences
    /// are reset then: a sender that comes back with an older counter (it
    /// restarts from its last saved `PackageID`) is not taken for a replay.
    func testReconnectedSenderWithAnOlderCounterIsAccepted() {
        let dedup = PackageDeduplicator()
        let now = Date()

        XCTAssertTrue(dedup.accept(9000, src: windows, isInput: true, now: now))
        XCTAssertFalse(dedup.accept(4000, src: windows, isInput: true, now: now))
        dedup.resetInputSequences()
        XCTAssertTrue(dedup.accept(4001, src: windows, isInput: true, now: now))
    }

    /// Last-resort grace: after a minute of silence an older ID is let through,
    /// so no counter mismatch can lock input out for good.
    func testOlderIDIsLetThroughAfterLongSilence() {
        let dedup = PackageDeduplicator()
        let now = Date()

        XCTAssertTrue(dedup.accept(9000, src: windows, isInput: true, now: now))
        XCTAssertTrue(dedup.accept(4000, src: windows, isInput: true, now: now.addingTimeInterval(61)))
    }

    func testInputIDCounterWrapAroundIsFollowed() {
        let dedup = PackageDeduplicator()
        let now = Date()

        XCTAssertTrue(dedup.accept(UInt32.max - 2, src: windows, isInput: true, now: now))
        XCTAssertTrue(dedup.accept(UInt32.max - 1, src: windows, isInput: true, now: now))
        XCTAssertTrue(dedup.accept(0, src: windows, isInput: true, now: now), "First ID after the wrap")
        XCTAssertTrue(dedup.accept(3, src: windows, isInput: true, now: now))
        XCTAssertFalse(dedup.accept(UInt32.max - 5, src: windows, isInput: true, now: now))
    }

    /// Each machine has its own counter.
    func testInputSequencesAreTrackedPerSender() {
        let dedup = PackageDeduplicator()
        let now = Date()

        XCTAssertTrue(dedup.accept(9000, src: windows, isInput: true, now: now))
        XCTAssertTrue(dedup.accept(7, src: otherMachine, isInput: true, now: now))
    }

    func testResetClearsTheInputSequences() {
        let dedup = PackageDeduplicator()
        let now = Date()

        XCTAssertTrue(dedup.accept(9000, src: windows, isInput: true, now: now))
        dedup.reset()
        XCTAssertTrue(dedup.accept(1, src: windows, isInput: true, now: now))
    }

    /// Collects what two sessions got through, from two threads.
    private final class Accepted: @unchecked Sendable {
        private let lock = NSLock()
        private var ids = Set<UInt32>()
        private(set) var twice = false

        func add(_ id: UInt32) {
            lock.lock()
            defer { lock.unlock() }
            if !ids.insert(id).inserted { twice = true }
        }

        var count: Int {
            lock.lock()
            defer { lock.unlock() }
            return ids.count
        }
    }

    /// Both sessions deliver every packet at about the same time. Whatever the
    /// interleaving, each packet has to come out exactly once: the ring check
    /// and the sequence check are one decision. As two calls, a copy that
    /// passed the ring on one session could turn the other session's copy into
    /// a duplicate and then fail the sequence check against the next packet —
    /// dropped by both.
    func testTwoRacingSessionsNeverLoseAPacket() {
        let dedup = PackageDeduplicator()
        let accepted = Accepted()
        let windows = MachineID(rawValue: 1)
        let now = Date()

        DispatchQueue.concurrentPerform(iterations: 2) { session in
            for id: UInt32 in 1...20_000 {
                // One session trails the other by a varying amount.
                if (id + UInt32(session) * 13) % 97 == 0 { _ = sched_yield() }
                if (id + UInt32(session) * 7) % 401 == 0 { usleep(1) }
                if dedup.accept(id, src: windows, isInput: true, now: now) {
                    accepted.add(id)
                }
            }
        }

        XCTAssertFalse(accepted.twice, "No packet may be dispatched twice")
        XCTAssertEqual(accepted.count, 20_000, "No packet may be lost")
    }

    // MARK: - Control hand-off

    /// PowerToys PackageType.cs: HideMouse = 50, MachineSwitched = 77.
    func testControlHandOffPacketTypesMatchPowerToys() {
        XCTAssertEqual(PackageType.hideMouse.rawValue, 50)
        XCTAssertEqual(PackageType.machineSwitched.rawValue, 77)
    }

    /// Button-ups and key-ups must be recognizable, so they are never dropped
    /// by the connection-state guard (PowerToys WM_LBUTTONUP = 0x0202 etc.,
    /// LLKHF_UP = 0x80).
    func testReleaseEventsAreRecognized() {
        XCTAssertTrue(MouseData(x: 10, y: 20, wheelDelta: 0, dwFlags: 0x0202).wmMessage?.isButtonUp ?? false)
        XCTAssertTrue(MouseData(x: 10, y: 20, wheelDelta: 0, dwFlags: 0x0205).wmMessage?.isButtonUp ?? false)
        XCTAssertFalse(MouseData(x: 10, y: 20, wheelDelta: 0, dwFlags: 0x0201).wmMessage?.isButtonUp ?? true)
        XCTAssertFalse(MouseData(x: 10, y: 20, wheelDelta: 0, dwFlags: 0x0200).wmMessage?.isButtonUp ?? true)

        XCTAssertTrue(KeyboardData(vkCode: 0x41, flags: 0x80).isKeyUp)
        XCTAssertFalse(KeyboardData(vkCode: 0x41, flags: 0x00).isKeyUp)
    }
}
