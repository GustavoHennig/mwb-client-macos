import Foundation

/// Circular buffer of recently seen packet IDs for duplicate detection.
/// Matches PowerToys Receiver.cs dedup behavior with a 50-entry window.
///
/// PowerToys keeps both a client (outbound) and a server (inbound) socket per
/// machine pair and sends input on every connected socket to the target, so
/// the same packet routinely arrives through more than one session. The dedup
/// window must therefore be shared across all sessions — use `shared`.
final class PackageDeduplicator: @unchecked Sendable {
    // All mutable state is guarded by `lock`, hence @unchecked Sendable.
    private let lock = NSLock()
    private var seenIDs: [UInt32] = []
    private var seenSet: Set<UInt32> = []
    private var index: Int = 0
    private static let capacity = 50

    static let shared = PackageDeduplicator()

    /// Packet types the reference receiver leaves out of the ring
    /// (Receiver.cs `PreProcess`): they travel over a single socket.
    static let exemptFromDedup: Set<PackageType> = [.handshake, .handshakeAck, .clipboardText, .clipboardImage]

    /// Whether a packet type carries input and is subject to the sequence check.
    static func carriesInput(_ type: PackageType) -> Bool {
        type == .keyboard || type == .mouse || type == .nextMachine
    }

    // MARK: Input sequences

    /// Newest input-packet ID accepted so far, per sender.
    private var newestInputIDs: [MachineID: UInt32] = [:]

    /// When the last input packet was accepted.
    private var lastInputAcceptedAt = Date.distantPast

    /// Input packets dropped as stale replays since the last
    /// ``takeStaleDropCount()``.
    private var staleDropCount = 0

    /// Last-resort grace: input silent for this long lets an older ID through.
    ///
    /// Restarting the sender always comes with a new connection, which is when
    /// ``resetInputSequences()`` runs; this only bounds the damage if IDs ever
    /// go backwards some other way.
    private static let replayGracePeriod: TimeInterval = 60

    /// Decides in one step whether a packet is new and has to be dispatched.
    ///
    /// Two checks, under one lock:
    ///
    /// 1. The ring. The receiver keeps the last 50 IDs (Receiver.cs,
    ///    `QUEUE_SIZE`); an ID in it is a copy that another session already
    ///    dispatched.
    /// 2. The sequence, for input packets only (keyboard, mouse, NextMachine).
    ///    They take their IDs from one increasing counter on the sender
    ///    (PowerToys `SkSend`: `Interlocked.Increment`) and arrive on every
    ///    session to us. A copy coming in through a lagging session later than
    ///    the ring window looks like a new packet and would be replayed — a
    ///    replayed key-down whose key-up falls inside the window leaves the key
    ///    stuck down. Both sessions deliver in order, so the first copy of a
    ///    packet is always the newest so far: anything not newer is a replay.
    ///
    /// Both sessions call this at about the same time for every packet, so the
    /// two checks cannot be separate calls: a copy that passes the ring on one
    /// session makes the other session's copy a duplicate, and if the first one
    /// were then to fail the sequence check against the next packet, neither
    /// session would dispatch it.
    func accept(_ id: UInt32, src: MachineID, isInput: Bool, now: Date = Date()) -> Bool {
        lock.lock()
        defer { lock.unlock() }

        if seenSet.contains(id) {
            return false
        }
        if seenIDs.count < Self.capacity {
            seenIDs.append(id)
        } else {
            let evicted = seenIDs[index]
            seenSet.remove(evicted)
            seenIDs[index] = id
            index = (index + 1) % Self.capacity
        }
        seenSet.insert(id)

        guard isInput else { return true }

        if let newest = newestInputIDs[src] {
            // Circular distance: positive when `id` is newer, also across the
            // counter's wrap-around. Half the range rules out genuine wrap.
            let distance = Int32(bitPattern: id &- newest)
            let rested = now.timeIntervalSince(lastInputAcceptedAt) > Self.replayGracePeriod
            if distance <= 0, distance > Int32.min / 2, !rested {
                staleDropCount += 1
                return false
            }
        }

        newestInputIDs[src] = id
        lastInputAcceptedAt = now
        return true
    }

    /// Forgets the input sequences. Called when the connection to the remote is
    /// (re-)established: a sender that comes back with an older counter —
    /// PowerToys restarts from its last saved `PackageID` — must not be taken
    /// for a replay.
    func resetInputSequences() {
        lock.lock()
        defer { lock.unlock() }
        newestInputIDs.removeAll()
        lastInputAcceptedAt = .distantPast
    }

    /// Number of input packets dropped as stale replays since the last call.
    func takeStaleDropCount() -> Int {
        lock.lock()
        defer { lock.unlock() }
        let count = staleDropCount
        staleDropCount = 0
        return count
    }

    func reset() {
        lock.lock()
        defer { lock.unlock() }
        seenIDs.removeAll()
        seenSet.removeAll()
        index = 0
        newestInputIDs.removeAll()
        lastInputAcceptedAt = .distantPast
        staleDropCount = 0
    }
}
