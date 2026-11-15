#if canImport(Combine)
import Combine
#endif
import Foundation
import SentinelFFI

/// A message in a conversation.
public struct ChatMessage: Identifiable, Equatable, Sendable {
    public var id: String { messageId + (outgoing ? ">" : "<") }
    public let messageId: String
    /// Fingerprint (hex) of the other person.
    public let peer: String
    public let outgoing: Bool
    public let body: String
    public let sentAt: UInt64
    /// "pending", "in-transit", "relay-acked", "delivered", "failed", "received".
    public var status: String
}

/// Conversations displayed by the UI (the state lives in the Rust core).
public final class Conversations: ObservableObject {
    @Published public private(set) var messages: [ChatMessage] = []
    public init() {}

    public func with(_ peer: String) -> [ChatMessage] { messages.filter { $0.peer == peer } }

    func add(_ m: ChatMessage) {
        guard !messages.contains(where: { $0.messageId == m.messageId && $0.peer == m.peer }) else { return }
        messages = (messages + [m]).sorted { $0.sentAt < $1.sentAt }
    }

    /// Replaces the list with the history stored (encrypted) in the core.
    func load(_ items: [HistoryItem], statusOf: (String) -> String) {
        let known = Dictionary(messages.map { ($0.messageId + $0.peer, $0) }, uniquingKeysWith: { a, _ in a })
        messages = items.map { h in
            if let k = known[h.id + h.peer] { return k }
            let st = h.outgoing ? { let s = statusOf(h.id); return s == "unknown" ? "sent" : s }() : "received"
            return ChatMessage(messageId: h.id, peer: h.peer, outgoing: h.outgoing, body: h.body, sentAt: h.at, status: st)
        }.sorted { $0.sentAt < $1.sentAt }
    }

    func setStatus(_ id: String, _ status: String) {
        messages = messages.map { m in
            var m = m
            if m.messageId == id && m.outgoing { m.status = status }
            return m
        }
    }
}
