#if canImport(Combine)
import Combine
#endif
import Foundation
import SentinelFFI

/// Messages loaded in the UI from the stored history.
let historyShown: UInt32 = 2000

/// Drives the Rust mesh node from radio events and executes its actions
/// (same logic as the Android `MeshController`, tested there on the JVM and
/// here with `swift test`).
public final class MeshController: RadioEvents, ObservableObject {
    @Published public private(set) var sos: [SosInfo] = []
    /// COMMUNITY reports nearby, grouped by area and category (unverified).
    @Published public private(set) var communityReports: [CommunityCluster] = []
    private let community = CommunityFeed()
    // Pseudonymous author key, new at each start.
    private let authorSeed = Data((0..<32).map { _ in UInt8.random(in: 0...255) })
    public private(set) var dropped = 0
    private let node: MeshNode
    private let radio: RadioLink
    private let device: SentinelDevice
    private let feed: AlertFeed
    private let conversations: Conversations
    private let clock: Clock
    private var bundleToMessage: [String: String] = [:]
    private let lock = NSRecursiveLock()

    init(node: MeshNode, radio: RadioLink, device: SentinelDevice, feed: AlertFeed,
         conversations: Conversations, clock: Clock) {
        self.node = node
        self.radio = radio
        self.device = device
        self.feed = feed
        self.conversations = conversations
        self.clock = clock
    }

    private func locked<T>(_ f: () throws -> T) rethrows -> T {
        lock.lock(); defer { lock.unlock() }
        return try f()
    }

    public func neighbourUp(_ peer: UInt64) {
        locked { run((try? node.neighbourUp(peer: peer, now: clock.now())) ?? []) }
    }

    public func neighbourDown(_ peer: UInt64) {
        locked { try? node.neighbourDown(peer: peer) }
    }

    public func frame(from peer: UInt64, _ frame: Data) {
        locked { run((try? node.frame(from: peer, bytes: frame, now: clock.now())) ?? []) }
    }

    /// Periodic timer (every few seconds).
    public func tick() {
        locked {
            run((try? node.tick(now: clock.now())) ?? [])
            try? device.tick(now: clock.now())
            feed.expire()
            communityReports = (try? community.view(now: clock.now())) ?? []
        }
    }

    /// Broadcasts a COMMUNITY report (category: flooding, blocked_road,
    /// fire_smoke, need_help, resources, other); the core rounds the
    /// position (~100 m). Returns false if refused.
    @discardableResult
    public func reportCommunity(category: String, text: String, lat: Double, lon: Double) -> Bool {
        locked {
            let now = clock.now()
            guard let raw = try? communityReport(authorSeed: authorSeed, at: now, lat: lat, lon: lon,
                                                 categoryName: category, text: text),
                  (try? community.receive(raw: raw, now: now)) == "kept" else { return false }
            communityReports = (try? community.view(now: now)) ?? []
            if let o = try? node.originate(priorityClass: Priority.community, dest: Data(), payload: raw,
                                           ttlSecs: 24 * 3600, now: now) { run(o.actions) }
            return true
        }
    }

    /// Battery level: below the threshold only alerts and SOS are relayed.
    public func setBattery(_ pct: Int) { try? node.setBattery(pct: UInt8(max(0, min(100, pct)))) }

    /// "active", "eco" or "off".
    public func setRelayMode(_ mode: String) throws { try node.setRelayMode(mode: mode) }

    /// Sends a text to every device of a contact.
    @discardableResult
    public func sendText(to: String, body: String) throws -> String {
        try locked {
            let now = clock.now()
            let out = try device.sendText(to: to, body: body, now: now)
            conversations.add(ChatMessage(messageId: out.id, peer: to, outgoing: true, body: body,
                                          sentAt: now, status: "pending"))
            for c in out.copies { try originate(c, Priority.family, messageId: out.id) }
            return out.id
        }
    }

    /// Broadcasts a signed SOS (pass NaN to withhold the position).
    public func sendSos(_ text: String, lat: Double = .nan, lon: Double = .nan) throws {
        try locked {
            let now = clock.now()
            let payload = try device.sos(text: text, lat: lat, lon: lon, now: now)
            run(try node.originate(priorityClass: Priority.sos, dest: Data(), payload: payload,
                                   ttlSecs: 6 * 3600, now: now).actions)
        }
    }

    /// Relays a verified alert into the mesh; refused if invalid.
    @discardableResult
    public func relayAlert(_ envelope: Data) -> Bool {
        locked {
            guard let v = feed.ingest(envelope), v.mayRelay else { return false }
            guard let o = try? node.originate(priorityClass: Priority.alert, dest: Data(), payload: envelope,
                                              ttlSecs: 12 * 3600, now: clock.now()) else { return false }
            run(o.actions)
            return true
        }
    }

    /// Sends prepared end-to-end encrypted copies (catch-up, announcements).
    public func sendCopies(_ copies: [OutgoingCopy]) throws {
        try locked { for c in copies { try originate(c, Priority.family, messageId: nil) } }
    }

    func reloadHistory() {
        let items = (try? device.history(peer: "", limit: historyShown)) ?? []
        conversations.load(items) { (try? device.messageStatus(id: $0)) ?? "unknown" }
    }

    private func originate(_ c: OutgoingCopy, _ p: UInt8, messageId: String?) throws {
        let o = try node.originate(priorityClass: p, dest: c.tag, payload: c.wire, ttlSecs: 7 * 86400, now: clock.now())
        if let id = messageId {
            bundleToMessage[o.id.hex] = id
            try device.markInTransit(id: id)
            conversations.setStatus(id, (try? device.messageStatus(id: id)) ?? "pending")
        }
        run(o.actions)
    }

    private func run(_ actions: [MeshAction]) {
        for a in actions {
            switch a {
            case let .send(to, frame): radio.send(peer: to, frame: frame)
            case let .deliver(priority, payload): deliver(priority, payload)
            case let .relayAcked(id):
                if let m = bundleToMessage[id.hex] {
                    try? device.markRelayAcked(id: m)
                    conversations.setStatus(m, (try? device.messageStatus(id: m)) ?? "relay-acked")
                }
            case let .expired(id):
                if let m = bundleToMessage.removeValue(forKey: id.hex) {
                    conversations.setStatus(m, (try? device.messageStatus(id: m)) ?? "failed")
                }
            case .quarantined: break
            }
        }
    }

    private func deliver(_ priority: UInt8, _ payload: Data) {
        let now = clock.now()
        switch priority {
        case Priority.alert: feed.ingest(payload)
        case Priority.sos:
            if let s = try? device.openSos(payload: payload, now: now) { sos.append(s) }
        case Priority.community:
            if (try? community.receive(raw: payload, now: now)) == "kept" {
                communityReports = (try? community.view(now: now)) ?? []
            }
        default:
            guard let ev = try? device.receive(wire: payload, now: now) else { dropped += 1; return }
            switch ev.kind {
            case "text":
                conversations.add(ChatMessage(messageId: ev.id, peer: ev.from, outgoing: false, body: ev.body,
                                              sentAt: ev.sentAt, status: "received"))
            case "sent-elsewhere":
                conversations.add(ChatMessage(messageId: ev.id, peer: ev.peer, outgoing: true, body: ev.body,
                                              sentAt: ev.sentAt, status: "sent-elsewhere"))
            case "delivered":
                conversations.setStatus(ev.id, (try? device.messageStatus(id: ev.id)) ?? "delivered")
            case "history-synced":
                reloadHistory()
            default: break
            }
            if let r = ev.reply { try? originate(r, Priority.family, messageId: nil) }
        }
    }
}
