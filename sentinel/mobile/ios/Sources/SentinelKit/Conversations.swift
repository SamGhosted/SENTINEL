import Combine
import Foundation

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

    func setStatus(_ id: String, _ status: String) {
        messages = messages.map { m in
            var m = m
            if m.messageId == id && m.outgoing { m.status = status }
            return m
        }
    }
}
