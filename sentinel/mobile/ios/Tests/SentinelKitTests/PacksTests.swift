import Foundation
import SentinelFFI
import XCTest
@testable import SentinelKit

/// Serves the fixture pack as the SENTINEL server does; can corrupt chunks.
final class FakeServer: Transport {
    let dir: URL
    let corrupt: Bool
    var urls: [String] = []
    init(corrupt: Bool = false) {
        dir = Fixtures.dir.appendingPathComponent("pack")
        self.corrupt = corrupt
    }
    func get(_ url: String, maxBytes: Int) -> Data? {
        urls.append(url)
        var d: Data?
        if url == "https://packs.test/v1/packs/FR" {
            d = try? Data(contentsOf: dir.appendingPathComponent("manifest.spk"))
        } else if url.hasPrefix("https://packs.test/v1/chunks/") {
            d = try? Data(contentsOf: dir.appendingPathComponent("chunks/" + url.split(separator: "/").last!))
            if corrupt, var b = d { b[b.startIndex] ^= 1; d = b }
        }
        guard let out = d, out.count <= maxBytes else { return nil }
        return out
    }
}

final class PacksTests: XCTestCase {
    private func app() throws -> SentinelApp {
        try SentinelApp.ephemeral(roots: [Fixtures.root], radio: NullRadio(), clock: TestClock())
    }

    func testDownloadVerifiesInstallsAndFeedsTheApp() throws {
        let a = try app()
        XCTAssertEqual(a.downloadPack(server: PackServer(baseURL: "https://packs.test", transport: FakeServer(corrupt: true)), country: "FR"), .refused)
        XCTAssertTrue(a.packContents.installed.isEmpty)
        let server = FakeServer()
        XCTAssertEqual(a.downloadPack(server: PackServer(baseURL: "https://packs.test/", transport: server), country: "FR"),
                       .installed(country: "FR", version: 1))
        XCTAssertTrue(server.urls.allSatisfy { $0.hasPrefix("https://packs.test/v1/packs/") || $0.hasPrefix("https://packs.test/v1/chunks/") })
        XCTAssertEqual(a.packContents.emergency.map(\.number), ["112", "15"])
        XCTAssertEqual(a.packContents.documents.count, 2)
        XCTAssertEqual(a.downloadPack(server: PackServer(baseURL: "https://packs.test", transport: server), country: "FR"), .upToDate)
        XCTAssertEqual(a.downloadPack(server: PackServer(baseURL: "https://packs.test", transport: server), country: "BE"), .unreachable)
        XCTAssertEqual(try a.packs.learningPaths(country: "FR", now: 1_800_000_100).first?.next, "test-alerter")
        // Read, then mark done: the path moves on.
        XCTAssertEqual(try a.packs.content(country: "FR", id: "test-alerter", now: 1_800_000_100).title, "[TEST] Alerter")
        try a.packs.completeContent(id: "test-alerter", at: 1_800_000_100)
        XCTAssertEqual(try a.packs.learningPaths(country: "FR", now: 1_800_000_100).first?.next, "test-pls")
    }

    func testPackFileSharedOfflineAndTamperedFileRefused() throws {
        let a = try app()
        XCTAssertEqual(a.installPackFile(path: Fixtures.dir.appendingPathComponent("pack/FR.spkb").path),
                       .installed(country: "FR", version: 1))
        let shared = FileManager.default.temporaryDirectory.appendingPathComponent("shared-\(UUID()).spkb")
        try a.exportPackFile(country: "FR", path: shared.path)
        var bytes = [UInt8](try Data(contentsOf: shared))
        bytes[bytes.count - 5] ^= 1
        let bad = FileManager.default.temporaryDirectory.appendingPathComponent("bad-\(UUID()).spkb")
        try Data(bytes).write(to: bad)
        let b = try app()
        XCTAssertEqual(b.installPackFile(path: bad.path), .refused)
        XCTAssertTrue(b.packContents.installed.isEmpty)
        XCTAssertEqual(b.installPackFile(path: shared.path), .installed(country: "FR", version: 1))
        XCTAssertEqual(b.installPackFile(path: shared.path), .upToDate)
    }

    func testRealTransportRefusesAnythingButHTTPS() {
        XCTAssertNil(HTTPSTransport().get("http://packs.test/v1/packs/FR", maxBytes: 10))
        XCTAssertNil(PackServer(baseURL: "https://packs.test", transport: FakeServer()).fetch(hash: "../../etc/passwd"))
        XCTAssertNil(PackServer(baseURL: "https://packs.test", transport: FakeServer()).manifest(country: "fr/../x"))
    }

    func testOfflineMapStyleIsLocalWithMeetingPoints() throws {
        let a = try app()
        XCTAssertNil(a.offlineMap(meetingPoints: []))
        _ = a.installPackFile(path: Fixtures.dir.appendingPathComponent("pack/FR.spkb").path)
        a.setPosition(lat: 48.85, lon: 2.35)
        let m = try XCTUnwrap(a.offlineMap(meetingPoints: [MapPoint(lat: 48.86, lon: 2.34, name: "Gymnase \"Nord\"")]))
        XCTAssertEqual(m.info.maxZoom, 14)
        XCTAssertTrue(m.styleJSON.contains("pmtiles://file://"))
        XCTAssertTrue(m.styleJSON.contains("\"meeting\"") && m.styleJSON.contains("\"me\"") && m.styleJSON.contains("\"shelters\""))
        XCTAssertFalse(m.styleJSON.contains("http://") || m.styleJSON.contains("https://"))
    }
}
