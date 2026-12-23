import Foundation

/// In-memory duplex transport standing in for a TCP connection.
///
/// `PipeTransport.pair()` returns both endpoints: whatever one writes, the
/// other reads. Tests can cut the wire (`forwards = false`) to capture and forge
/// records, like the `Loopback` stream of PowerToys' AuthenticatedStreamTests.
final class PipeTransport: MWBByteTransport, @unchecked Sendable {

    private enum Event {
        case chunk(Data)
        case end
    }

    private let lock = NSLock()
    private var incoming = Data()
    private var closed = false
    private var waiters: [(maxCount: Int, CheckedContinuation<Event, Never>)] = []
    private var recordedWrites: [Data] = []
    private var forwardsWrites = true
    private weak var peer: PipeTransport?

    static func pair() -> (PipeTransport, PipeTransport) {
        let a = PipeTransport()
        let b = PipeTransport()
        a.peer = b
        b.peer = a
        return (a, b)
    }

    /// Every write in order, exactly as it was handed to the transport.
    var writes: [Data] {
        lock.lock()
        defer { lock.unlock() }
        return recordedWrites
    }

    /// false: outgoing bytes are still recorded in `writes`, but never reach the peer.
    var forwards: Bool {
        get {
            lock.lock()
            defer { lock.unlock() }
            return forwardsWrites
        }
        set {
            lock.lock()
            forwardsWrites = newValue
            lock.unlock()
        }
    }

    /// Puts bytes on the wire as if the peer had sent them.
    func inject(_ data: Data) {
        lock.lock()
        incoming.append(data)
        if let first = waiters.first, let woken = dequeue(maxCount: first.maxCount) {
            waiters.removeFirst().1.resume(returning: woken)
        }
        lock.unlock()
    }

    // MARK: MWBByteTransport

    func read(maxCount: Int) async throws -> Data? {
        await withTaskCancellationHandler {
            let event: Event = await withCheckedContinuation { continuation in
                lock.lock()
                if let ready = dequeue(maxCount: maxCount) {
                    lock.unlock()
                    continuation.resume(returning: ready)
                } else {
                    waiters.append((maxCount, continuation))
                    lock.unlock()
                }
            }
            switch event {
            case .chunk(let data): return data
            case .end: return nil
            }
        } onCancel: {
            self.close()
        }
    }

    func write(_ data: Data) async throws {
        send(data)
    }

    func send(_ data: Data) {
        lock.lock()
        recordedWrites.append(data)
        let forwards = forwardsWrites
        lock.unlock()
        if forwards {
            peer?.inject(data)
        }
    }

    func close() {
        lock.lock()
        closed = true
        let pending = waiters
        waiters.removeAll()
        lock.unlock()
        for waiter in pending {
            lock.lock()
            let event = dequeue(maxCount: waiter.maxCount) ?? .end
            lock.unlock()
            waiter.1.resume(returning: event)
        }
    }

    /// Caller holds `lock`.
    private func dequeue(maxCount: Int) -> Event? {
        guard !incoming.isEmpty else {
            return closed ? .end : nil
        }
        let count = min(maxCount, incoming.count)
        let chunk = incoming.prefix(count)
        incoming.removeFirst(count)
        return .chunk(Data(chunk))
    }
}
