import Foundation
import SentinelFFI

/// Everything one installation needs, wired together. Security-relevant work
/// all happens in the Rust core.
public final class SentinelApp {
    public let device: SentinelDevice
    public let verifier: AlertVerifier
    public let clock: Clock
    public let alerts: AlertFeed
    public let conversations = Conversations()
    public let mesh: MeshController

    private init(device: SentinelDevice, verifier: AlertVerifier, radio: RadioLink, clock: Clock) throws {
        self.device = device
        self.verifier = verifier
        self.clock = clock
        alerts = AlertFeed(verifier: verifier, clock: clock)
        mesh = MeshController(node: try device.meshNode(verifier: verifier), radio: radio, device: device,
                              feed: alerts, conversations: conversations, clock: clock)
    }

    /// Opens (or creates) the installation in `dir`.
    public static func open(dir: String, vault: NativeVault, roots: [String], radio: RadioLink,
                            clock: Clock = SystemClock()) throws -> SentinelApp {
        try SentinelApp(device: try SentinelDevice.open(dir: dir, vault: vault),
                        verifier: try AlertVerifier(roots: roots), radio: radio, clock: clock)
    }

    /// In-memory installation (previews, tests).
    public static func ephemeral(roots: [String], radio: RadioLink, clock: Clock = SystemClock()) throws -> SentinelApp {
        try SentinelApp(device: try SentinelDevice.ephemeral(), verifier: try AlertVerifier(roots: roots),
                        radio: radio, clock: clock)
    }

    public var fingerprint: String { (try? device.fingerprint()) ?? "" }
    public func myCard() throws -> Data { try device.myCard(now: clock.now()) }

    @discardableResult
    public func addContact(_ handle: String, qr: Data, inPerson: Bool) throws -> ContactChange {
        try device.addContact(handle: handle, qr: qr, inPerson: inPerson)
    }

    public func contacts() -> [ContactInfo] { (try? device.contacts()) ?? [] }
    public func suggestUrgency() -> Bool { UrgencyMode.shouldSuggest(alerts.alerts, now: clock.now()) }
}
