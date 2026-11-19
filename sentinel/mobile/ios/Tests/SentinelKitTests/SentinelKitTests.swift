import Foundation
import SentinelFFI
import XCTest
@testable import SentinelKit

final class AlertFeedTests: XCTestCase {
    func testOfficialShownExerciseLabelled() throws {
        let clock = TestClock()
        let feed = AlertFeed(verifier: try AlertVerifier(roots: [Fixtures.root]), clock: clock)
        XCTAssertEqual(feed.ingest(Fixtures.actual)?.kind, "official")
        XCTAssertEqual(feed.ingest(Fixtures.exercise)?.kind, "exercise")
        XCTAssertEqual(feed.alerts.count, 2)
        XCTAssertFalse(feed.alerts[0].exercise, "official alerts come first")
        XCTAssertTrue(UrgencyMode.shouldSuggest(feed.alerts, now: clock.now()))
    }

    func testTamperedUnknownRootAndExpiredNeverShown() throws {
        let clock = TestClock()
        let feed = AlertFeed(verifier: try AlertVerifier(roots: [Fixtures.root]), clock: clock)
        XCTAssertEqual(feed.ingest(Fixtures.tampered(Fixtures.actual))?.kind, "rejected")
        XCTAssertEqual(feed.ingest(Data("junk".utf8))?.kind, "rejected")
        let other = AlertFeed(verifier: try AlertVerifier(roots: []), clock: clock)
        XCTAssertEqual(other.ingest(Fixtures.actual)?.kind, "rejected")
        XCTAssertTrue(feed.alerts.isEmpty && other.alerts.isEmpty)
        feed.ingest(Fixtures.actual)
        clock.t += 7 * 3600
        feed.expire()
        XCTAssertTrue(feed.alerts.isEmpty)
        XCTAssertEqual(feed.ingest(Fixtures.actual)?.kind, "rejected")
    }

    func testUrgencyOnlyInsideTheArea() throws {
        let clock = TestClock()
        let feed = AlertFeed(verifier: try AlertVerifier(roots: [Fixtures.root]), clock: clock)
        feed.setPosition(lat: 43.30, lon: 5.37)
        feed.ingest(Fixtures.actual)
        XCTAssertFalse(UrgencyMode.shouldSuggest(feed.alerts, now: clock.now()))
        feed.setPosition(lat: 48.86, lon: 2.34)
        feed.ingest(Fixtures.actual)
        XCTAssertTrue(UrgencyMode.shouldSuggest(feed.alerts, now: clock.now()))
    }
}

final class MeshTests: XCTestCase {
    private func pair(_ air: Air, _ clock: TestClock) throws -> (SentinelApp, SentinelApp) {
        let a = try air.join { try SentinelApp.ephemeral(roots: [Fixtures.root], radio: $0, clock: clock) }
        let b = try air.join { try SentinelApp.ephemeral(roots: [Fixtures.root], radio: $0, clock: clock) }
        try a.addContact("bob", qr: try b.myCard(), inPerson: true)
        try b.addContact("alice", qr: try a.myCard(), inPerson: true)
        return (a, b)
    }

    func testTextThroughMeshComesBackDelivered() throws {
        let air = Air(), clock = TestClock()
        let (alice, bob) = try pair(air, clock)
        let id = try alice.mesh.sendText(to: bob.fingerprint, body: "On se retrouve à l'école")
        air.meetAll()
        air.drain()
        XCTAssertEqual(bob.conversations.with(alice.fingerprint).map(\.body), ["On se retrouve à l'école"])
        XCTAssertEqual(try alice.device.messageStatus(id: id), "delivered")
    }

    func testSosAndOnlyValidAlertsRelayed() throws {
        let air = Air(), clock = TestClock()
        let (alice, bob) = try pair(air, clock)
        try alice.mesh.sendSos("Coincés au 2e étage", lat: 48.85, lon: 2.35)
        XCTAssertTrue(alice.mesh.relayAlert(Fixtures.actual))
        XCTAssertFalse(alice.mesh.relayAlert(Fixtures.tampered(Fixtures.actual)))
        air.meetAll()
        XCTAssertEqual(bob.mesh.sos.map(\.text), ["Coincés au 2e étage"])
        XCTAssertEqual(bob.alerts.alerts.count, 1)
    }

    func testCommunityReportsCrossTheMeshUnverified() throws {
        let air = Air(), clock = TestClock()
        let (alice, bob) = try pair(air, clock)
        XCTAssertTrue(alice.mesh.reportCommunity(category: "flooding", text: "Rue inondée", lat: 48.8566, lon: 2.3522))
        XCTAssertFalse(alice.mesh.reportCommunity(category: "nope", text: "x", lat: 48, lon: 2))
        air.meetAll()
        XCTAssertEqual(bob.mesh.communityReports.map(\.category), ["flooding"])
        bob.mesh.reportCommunity(category: "flooding", text: "Je confirme", lat: 48.8567, lon: 2.3521)
        XCTAssertEqual(bob.mesh.communityReports.first?.distinctAuthors, 2)
    }

    func testPositionIsValidatedAndKeptOnThePhone() throws {
        let app = try SentinelApp.ephemeral(roots: [Fixtures.root], radio: NullRadio(), clock: TestClock())
        app.setPosition(lat: 48.8566, lon: 2.3522)
        app.setPosition(lat: .nan, lon: 500)
        XCTAssertEqual(app.position?.lat, 48.8566)
    }

    func testPlanRemindersAreComputedOffline() throws {
        let plan = try PlanHandle()
        XCTAssertEqual(try plan.reminders(now: 1000).map(\.kind),
                       ["add_meeting_point", "add_contact", "review_plan", "family_drill"])
        try plan.markReviewed(at: 1000)
        XCTAssertFalse(try plan.reminders(now: 2000).map(\.kind).contains("review_plan"))
    }

    func testFamilyScenariosCrossTheBindings() throws {
        let plan = try PlanHandle()
        let mp = try plan.addMeetingPoint(name: "Gymnase", lat: 48.85, lon: 2.35)
        XCTAssertThrowsError(try plan.setScenario(hazardCode: "alien", meetingPoint: nil, contact: nil, note: ""))
        let ct = try plan.addContact(name: "Tante", phone: "+33 1 23 45 67 89")
        try plan.setScenario(hazardCode: "power_cut", meetingPoint: mp, contact: ct, note: "Lampes")
        XCTAssertEqual(try plan.scenarios().map(\.hazard), ["power_cut"])
        XCTAssertEqual(try plan.scenarios().first?.contact, ct)
        XCTAssertFalse(try plan.reminders(now: 0).map(\.kind).contains("add_contact"))
        try plan.remove(section: "meeting_points", id: mp)
        XCTAssertTrue(try plan.reminders(now: 0).contains { $0.kind == "fix_scenario" && $0.item == "power_cut" })
    }

    func testNewDeviceCatchesUpThroughTheMesh() throws {
        let air = Air(), clock = TestClock()
        let (alice, bob) = try pair(air, clock)
        try alice.mesh.sendText(to: bob.fingerprint, body: "Avant la tablette")
        air.meetAll()
        let tablet = try air.join { try SentinelApp.ephemeral(roots: [Fixtures.root], radio: $0, clock: clock) }
        try tablet.linkToOwner(qr: try alice.myCard())
        try alice.addOwnDevice(qr: try tablet.myCard())
        air.meetAll()
        XCTAssertEqual(tablet.conversations.with(bob.fingerprint).map(\.body), ["Avant la tablette"])
        XCTAssertEqual(tablet.contacts().map(\.handle), ["bob", "owner"])
    }

    func testStateSurvivesRestartAndNeedsTheVault() throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString).path
        let vault = TestVault(), clock = TestClock(), radio = ForwardingRadio()
        let fp: String
        do {
            let app = try SentinelApp.open(dir: dir, vault: vault, roots: [Fixtures.root], radio: radio, clock: clock)
            let other = try SentinelApp.ephemeral(roots: [], radio: radio, clock: clock)
            try app.addContact("bob", qr: try other.myCard(), inPerson: true)
            try app.mesh.sendText(to: other.fingerprint, body: "gardé chiffré")
            fp = app.fingerprint
        }
        let again = try SentinelApp.open(dir: dir, vault: vault, roots: [Fixtures.root], radio: radio, clock: clock)
        XCTAssertEqual(again.fingerprint, fp)
        XCTAssertEqual(again.contacts().map(\.handle), ["bob"])
        XCTAssertEqual(again.conversations.messages.map(\.body), ["gardé chiffré"])
        XCTAssertThrowsError(try SentinelApp.open(dir: dir, vault: TestVault(), roots: [], radio: radio, clock: clock))
    }
}

final class FrameChunkerTests: XCTestCase {
    func testEveryFrameSizeAnyOrder() {
        for size in [512, 2048, 8192, 32768] {
            let frame = Data((0..<size).map { UInt8(truncatingIfNeeded: $0 &* 31) })
            var chunks = FrameChunker.split(frameId: 7, frame: frame, capacity: 514)!
            chunks.reverse()
            let r = Reassembler()
            for c in chunks.dropLast() { XCTAssertNil(r.add(link: 1, chunk: c, now: 0)) }
            XCTAssertEqual(r.add(link: 1, chunk: chunks.last!, now: 0), frame)
        }
        XCTAssertNil(FrameChunker.split(frameId: 1, frame: Data(count: 40_000), capacity: 23))
    }

    func testLinksSeparatedStaleDropped() {
        let c = FrameChunker.split(frameId: 1, frame: Data(count: 2048), capacity: 200)!
        let r = Reassembler(ttl: 1)
        for x in c.dropLast() { _ = r.add(link: 1, chunk: x, now: 0) }
        XCTAssertNil(r.add(link: 2, chunk: c.last!, now: 0))
        XCTAssertNil(r.add(link: 1, chunk: c.last!, now: 5))
        XCTAssertNil(r.add(link: 1, chunk: Data([0, 1, 5, 3, 9]), now: 0))
    }
}

/// AI level 2 through the FFI, with a Swift "model" (foreign trait).
final class AssistantTests: XCTestCase {
    final class Model: NativeGenerator, @unchecked Sendable {
        let out: String
        var calls = 0
        init(_ out: String) { self.out = out }
        func generate(prompt: String, maxTokens: UInt32) throws -> String { calls += 1; return out }
    }

    func testGroundedSummaryAndEmergencyNeverGenerated() throws {
        let doc = #"{"meta":{"id":"eau","kind":"Academy","title":"Eau potable","lang":"fr","path":"eau.md","owner":"Croix-Rouge","validated_at":1,"review_at":4000000000,"medical":false},"sections":[{"heading":"Stocker","text":"Prévoir 3 litres d'eau par personne et par jour."}]}"#
        let a = try Assistant(documents: [Data(doc.utf8)], numbers: [EmergencyContact(service: "Urgences", number: "112")], now: now0)
        let m = Model("Prévoyez 3 litres d'eau par personne et par jour [1].")
        let r = a.askWithModel(question: "combien d'eau stocker", k: 3, now: now0, generator: m)
        XCTAssertTrue(r.summary.contains("[1]") && r.withheld.isEmpty)
        XCTAssertEqual(a.askWithModel(question: "il ne respire plus", k: 3, now: now0, generator: m).withheld, "vital-emergency")
        XCTAssertEqual(m.calls, 1)
        XCTAssertEqual(a.askWithModel(question: "combien d'eau stocker", k: 3, now: now0, generator: Model("Appelez le 0800 000 000 [1].")).withheld, "ungrounded")
    }
}
