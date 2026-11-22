import Foundation
import XCTest
@testable import SentinelKit

final class MultiRadioTests: XCTestCase {
    final class Recorder: RadioEvents {
        var up: [UInt64] = [], down: [UInt64] = [], frames: [(UInt64, Data)] = []
        func neighbourUp(_ p: UInt64) { up.append(p) }
        func neighbourDown(_ p: UInt64) { down.append(p) }
        func frame(from p: UInt64, _ f: Data) { frames.append((p, f)) }
    }
    final class Link: RadioLink {
        var sent: [(UInt64, Data)] = []
        func send(peer: UInt64, frame: Data) { sent.append((peer, frame)) }
    }

    func testFramesGoBackThroughTheTransportAndCollisionsAreReKeyed() {
        let mesh = Recorder()
        let multi = MultiRadio(mesh: mesh)
        let ble = Link(), mp = Link()
        let be = multi.events { ble }, me = multi.events { mp }
        be.neighbourUp(7)
        me.neighbourUp(7)
        XCTAssertEqual(Set(mesh.up).count, 2)
        let alias = mesh.up[1]
        multi.send(peer: 7, frame: Data([1]))
        multi.send(peer: alias, frame: Data([2]))
        XCTAssertEqual(ble.sent.map(\.0), [7])
        XCTAssertEqual(mp.sent.map(\.0), [7])
        me.frame(from: 7, Data([3]))
        XCTAssertEqual(mesh.frames.first?.0, alias)
        me.neighbourDown(7)
        XCTAssertEqual(mesh.down, [alias])
        multi.send(peer: alias, frame: Data([4]))
        XCTAssertEqual(mp.sent.count, 1)
    }
}
