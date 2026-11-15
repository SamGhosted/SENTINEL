#if canImport(Combine)
import Combine
#endif
import Foundation
import SentinelFFI

/// An alert shown to the user. Only built from a locally verified envelope.
public struct ShownAlert: Identifiable, Equatable, Sendable {
    public var id: String { identifier }
    public let identifier: String
    public let country: String
    public let issuer: String
    public let headline: String
    public let instruction: String
    public let severity: String
    public let expires: UInt64
    /// Always labelled as an exercise, never as official.
    public let exercise: Bool
    public let receivedAt: UInt64
    /// The alert area covers the user (or the position is unknown).
    public let concernsUser: Bool
    public var severe: Bool { severity == "Extreme" || severity == "Severe" }
}

/// Alerts verified locally (offline) by the Rust core. A rejected envelope
/// is never shown nor relayed: "zero false alert".
public final class AlertFeed: ObservableObject {
    @Published public private(set) var alerts: [ShownAlert] = []
    public private(set) var rejected = 0
    private let verifier: AlertVerifier
    private let clock: Clock
    private var position: (Double, Double, [String])?

    public init(verifier: AlertVerifier, clock: Clock) {
        self.verifier = verifier
        self.clock = clock
    }

    /// Last known position and administrative codes, kept on the device.
    public func setPosition(lat: Double, lon: Double, geocodes: [String] = []) {
        position = (lat, lon, geocodes)
    }

    /// Verifies an envelope; the alert is shown only if accepted.
    @discardableResult
    public func ingest(_ envelope: Data) -> AlertVerdict? {
        let now = clock.now()
        let verdict: AlertVerdict
        do {
            if let p = position {
                verdict = try verifier.verifyFor(envelope: envelope, now: now, lat: p.0, lon: p.1, geocodes: p.2)
            } else {
                verdict = try verifier.verify(envelope: envelope, now: now)
            }
        } catch {
            rejected += 1
            return nil
        }
        guard verdict.kind == "official" || verdict.kind == "exercise" else {
            rejected += 1
            return verdict
        }
        let a = ShownAlert(
            identifier: verdict.identifier, country: verdict.country, issuer: verdict.issuerId,
            headline: verdict.headline, instruction: verdict.instruction, severity: verdict.severity,
            expires: verdict.expires, exercise: verdict.kind == "exercise", receivedAt: now,
            concernsUser: verdict.concernsUser)
        alerts = (alerts.filter { $0.identifier != a.identifier } + [a])
            .filter { $0.expires > now }
            .sorted { l, r in
                if l.exercise != r.exercise { return !l.exercise }
                if l.severe != r.severe { return l.severe }
                return l.receivedAt > r.receivedAt
            }
        return verdict
    }

    /// Drops expired alerts.
    public func expire() {
        let now = clock.now()
        alerts = alerts.filter { $0.expires > now }
    }
}

/// Urgency mode: suggested (never forced) for an official, severe,
/// unexpired alert whose area covers the user.
public enum UrgencyMode {
    public static func shouldSuggest(_ alerts: [ShownAlert], now: UInt64) -> Bool {
        alerts.contains { !$0.exercise && $0.severe && $0.concernsUser && $0.expires > now }
    }
}
