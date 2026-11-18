import Foundation
import SentinelFFI

/// Time source (Unix seconds); injectable for tests.
public protocol Clock: Sendable {
    func now() -> UInt64
}

public struct SystemClock: Clock {
    public init() {}
    public func now() -> UInt64 { UInt64(Date().timeIntervalSince1970) }
}

/// Mesh priority classes (same as the Rust core).
public enum Priority {
    public static let alert: UInt8 = 0
    public static let sos: UInt8 = 1
    public static let family: UInt8 = 2
    public static let other: UInt8 = 3
    /// COMMUNITY local reports: broadcast, never vital, always unverified.
    public static let community: UInt8 = 5
}

/// The native radio layer (CoreBluetooth, Multipeer). It only moves opaque,
/// fixed-size frames produced by the core.
public protocol RadioLink: AnyObject {
    func send(peer: UInt64, frame: Data)
}

/// Events the radio reports to the mesh controller.
public protocol RadioEvents: AnyObject {
    func neighbourUp(_ peer: UInt64)
    func neighbourDown(_ peer: UInt64)
    func frame(from peer: UInt64, _ frame: Data)
}

/// A radio whose target is set once it exists.
public final class ForwardingRadio: RadioLink {
    public weak var target: RadioLink?
    public init() {}
    public func send(peer: UInt64, frame: Data) { target?.send(peer: peer, frame: frame) }
}

extension Data {
    var hex: String { map { String(format: "%02x", $0) }.joined() }
}
