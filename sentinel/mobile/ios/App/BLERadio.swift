import CoreBluetooth
import Foundation
import SentinelKit

/// CoreBluetooth transport for the mesh. Carries opaque frames produced by
/// the core; no local name is advertised, link ids are random per session.
/// Each phone is a peripheral (peers write to RX, it notifies on TX) and a
/// central of the peers it discovers.
final class BLERadio: NSObject, RadioLink {
    static let service = CBUUID(string: "5E7A1E10-4D3C-4B8A-9F2E-6C1D0B5A3E01")
    static let rx = CBUUID(string: "5E7A1E11-4D3C-4B8A-9F2E-6C1D0B5A3E01")
    static let tx = CBUUID(string: "5E7A1E12-4D3C-4B8A-9F2E-6C1D0B5A3E01")

    private weak var events: RadioEvents?
    private var central: CBCentralManager!
    private var peripheral: CBPeripheralManager!
    private var txChar: CBMutableCharacteristic?
    private let reassembler = Reassembler()
    private var nextFrame: UInt16 = 0
    // Main queue: the published UI state is updated from radio events.
    private let queue = DispatchQueue.main

    private final class Link {
        let id: UInt64
        var peer: CBPeripheral?
        var remoteRx: CBCharacteristic?
        var subscriber: CBCentral?
        var pending: [Data] = []
        var up = false
        init(id: UInt64) { self.id = id }
    }
    private var links: [UUID: Link] = [:]
    private var byId: [UInt64: Link] = [:]

    init(events: RadioEvents) {
        self.events = events
        super.init()
        central = CBCentralManager(delegate: self, queue: queue)
        peripheral = CBPeripheralManager(delegate: self, queue: queue)
    }

    private func link(_ uuid: UUID) -> Link {
        if let l = links[uuid] { return l }
        var id: UInt64
        repeat { id = UInt64.random(in: 1...UInt64(Int64.max)) } while byId[id] != nil
        let l = Link(id: id)
        links[uuid] = l
        byId[id] = l
        return l
    }

    private func up(_ l: Link) {
        if !l.up { l.up = true; events?.neighbourUp(l.id) }
    }

    private func down(_ uuid: UUID) {
        guard let l = links.removeValue(forKey: uuid) else { return }
        byId.removeValue(forKey: l.id)
        reassembler.forget(link: l.id)
        if l.up { events?.neighbourDown(l.id) }
    }

    func send(peer: UInt64, frame: Data) {
        queue.async { [self] in
            guard let l = byId[peer] else { return }
            nextFrame &+= 1
            if let p = l.peer, let rx = l.remoteRx {
                let cap = p.maximumWriteValueLength(for: .withResponse)
                for c in FrameChunker.split(frameId: nextFrame, frame: frame, capacity: cap) ?? [] {
                    p.writeValue(c, for: rx, type: .withResponse)
                }
            } else if let s = l.subscriber, let tx = txChar {
                l.pending += FrameChunker.split(frameId: nextFrame, frame: frame, capacity: s.maximumUpdateValueLength) ?? []
                flush(l, tx)
            }
        }
    }

    private func flush(_ l: Link, _ tx: CBMutableCharacteristic) {
        guard let s = l.subscriber else { return }
        while let c = l.pending.first, peripheral.updateValue(c, for: tx, onSubscribedCentrals: [s]) {
            l.pending.removeFirst()
        }
    }

    private func chunk(_ l: Link, _ data: Data) {
        guard let f = reassembler.add(link: l.id, chunk: data, now: Date().timeIntervalSince1970) else { return }
        up(l)
        events?.frame(from: l.id, f)
    }
}

extension BLERadio: CBCentralManagerDelegate, CBPeripheralDelegate {
    func centralManagerDidUpdateState(_ c: CBCentralManager) {
        if c.state == .poweredOn { c.scanForPeripherals(withServices: [Self.service]) }
    }

    func centralManager(_ c: CBCentralManager, didDiscover p: CBPeripheral, advertisementData: [String: Any], rssi: NSNumber) {
        let l = link(p.identifier)
        guard l.peer == nil, links.count <= 6 else { return }
        l.peer = p
        p.delegate = self
        c.connect(p)
    }

    func centralManager(_ c: CBCentralManager, didConnect p: CBPeripheral) { p.discoverServices([Self.service]) }

    func centralManager(_ c: CBCentralManager, didDisconnectPeripheral p: CBPeripheral, error: Error?) { down(p.identifier) }

    func peripheral(_ p: CBPeripheral, didDiscoverServices error: Error?) {
        guard let s = p.services?.first(where: { $0.uuid == Self.service }) else { return }
        p.discoverCharacteristics([Self.rx, Self.tx], for: s)
    }

    func peripheral(_ p: CBPeripheral, didDiscoverCharacteristicsFor s: CBService, error: Error?) {
        let l = link(p.identifier)
        for ch in s.characteristics ?? [] {
            if ch.uuid == Self.rx { l.remoteRx = ch }
            if ch.uuid == Self.tx { p.setNotifyValue(true, for: ch) }
        }
        up(l)
    }

    func peripheral(_ p: CBPeripheral, didUpdateValueFor ch: CBCharacteristic, error: Error?) {
        if ch.uuid == Self.tx, let v = ch.value { chunk(link(p.identifier), v) }
    }
}

extension BLERadio: CBPeripheralManagerDelegate {
    func peripheralManagerDidUpdateState(_ m: CBPeripheralManager) {
        guard m.state == .poweredOn else { return }
        let rx = CBMutableCharacteristic(type: Self.rx, properties: [.write], value: nil, permissions: [.writeable])
        let tx = CBMutableCharacteristic(type: Self.tx, properties: [.notify], value: nil, permissions: [.readable])
        let s = CBMutableService(type: Self.service, primary: true)
        s.characteristics = [rx, tx]
        m.add(s)
        txChar = tx
        // Only the service UUID: no local name.
        m.startAdvertising([CBAdvertisementDataServiceUUIDsKey: [Self.service]])
    }

    func peripheralManager(_ m: CBPeripheralManager, didReceiveWrite requests: [CBATTRequest]) {
        for r in requests where r.characteristic.uuid == Self.rx {
            if let v = r.value, r.offset == 0 { chunk(link(r.central.identifier), v) }
        }
        if let first = requests.first { m.respond(to: first, withResult: .success) }
    }

    func peripheralManager(_ m: CBPeripheralManager, central: CBCentral, didSubscribeTo ch: CBCharacteristic) {
        let l = link(central.identifier)
        l.subscriber = central
        up(l)
    }

    func peripheralManager(_ m: CBPeripheralManager, central: CBCentral, didUnsubscribeFrom ch: CBCharacteristic) {
        down(central.identifier)
    }

    func peripheralManagerIsReady(toUpdateSubscribers m: CBPeripheralManager) {
        guard let tx = txChar else { return }
        for l in links.values where !l.pending.isEmpty { flush(l, tx) }
    }
}
