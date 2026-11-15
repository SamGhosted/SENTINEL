import Foundation

/// Splits mesh frames into BLE-sized chunks `[frame id: 2][index: 1][count: 1][data]`
/// and reassembles them. No cryptography: frames are already protected by
/// the core, which rejects any corruption.
public enum FrameChunker {
    public static let header = 4
    public static let maxChunks = 255

    public static func split(frameId: UInt16, frame: Data, capacity: Int) -> [Data]? {
        let size = max(16, capacity - header)
        let count = max(1, (frame.count + size - 1) / size)
        guard count <= maxChunks else { return nil }
        return (0..<count).map { i in
            var c = Data([UInt8(frameId >> 8), UInt8(frameId & 0xff), UInt8(i), UInt8(count)])
            let lo = frame.startIndex + i * size
            c.append(frame[lo..<min(frame.endIndex, lo + size)])
            return c
        }
    }
}

/// Reassembles chunks per (link, frame id); stale partial frames expire.
public final class Reassembler {
    private struct Key: Hashable { let link: UInt64; let frame: UInt16 }
    private struct Partial { var chunks: [Data?]; let started: TimeInterval }
    private var partials: [Key: Partial] = [:]
    private let ttl: TimeInterval
    private let maxPending: Int
    private let lock = NSLock()

    public init(ttl: TimeInterval = 30, maxPending: Int = 64) {
        self.ttl = ttl
        self.maxPending = maxPending
    }

    public func add(link: UInt64, chunk: Data, now: TimeInterval) -> Data? {
        lock.lock(); defer { lock.unlock() }
        let b = [UInt8](chunk)
        guard b.count > FrameChunker.header else { return nil }
        let fid = UInt16(b[0]) << 8 | UInt16(b[1])
        let index = Int(b[2]), count = Int(b[3])
        guard count > 0, index < count else { return nil }
        partials = partials.filter { now - $0.value.started <= ttl }
        let key = Key(link: link, frame: fid)
        var p = partials[key] ?? {
            if partials.count >= maxPending, let oldest = partials.min(by: { $0.value.started < $1.value.started }) {
                partials.removeValue(forKey: oldest.key)
            }
            return Partial(chunks: Array(repeating: nil, count: count), started: now)
        }()
        guard p.chunks.count == count else { partials.removeValue(forKey: key); return nil }
        p.chunks[index] = Data(b[FrameChunker.header...])
        if p.chunks.contains(where: { $0 == nil }) {
            partials[key] = p
            return nil
        }
        partials.removeValue(forKey: key)
        return p.chunks.reduce(into: Data()) { $0.append($1!) }
    }

    public func forget(link: UInt64) {
        lock.lock(); defer { lock.unlock() }
        partials = partials.filter { $0.key.link != link }
    }
}
