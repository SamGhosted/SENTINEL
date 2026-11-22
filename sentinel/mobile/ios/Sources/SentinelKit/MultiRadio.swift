import Foundation

/// Combines several radio transports (CoreBluetooth, Multipeer
/// Connectivity) into the one RadioLink the mesh controller sends through.
/// Each transport reports to its own `events(for:)`: the combiner remembers
/// which transport a neighbour appeared on and sends its frames back through
/// it. A rare id collision between transports is resolved by re-keying.
public final class MultiRadio: RadioLink {
    private weak var mesh: RadioEvents?
    private var toLocal: [UInt64: (link: RadioLink, id: UInt64)] = [:]
    private var toCombined: [ObjectIdentifier: [UInt64: UInt64]] = [:]
    private var nextAlias: UInt64 = 1 << 63
    private let lock = NSLock()
    // Transports usually keep their events weakly: the combiner keeps them.
    private var retained: [Events] = []

    public init(mesh: RadioEvents) { self.mesh = mesh }

    final class Events: RadioEvents {
        weak var multi: MultiRadio?
        var link: (() -> RadioLink?)
        init(multi: MultiRadio, link: @escaping () -> RadioLink?) { self.multi = multi; self.link = link }
        func neighbourUp(_ peer: UInt64) { if let l = link() { multi?.up(l, peer) } }
        func neighbourDown(_ peer: UInt64) { if let l = link() { multi?.down(l, peer) } }
        func frame(from peer: UInt64, _ frame: Data) { if let l = link() { multi?.frame(l, peer, frame) } }
    }

    /// The events of a transport; `link` is read when an event arrives (the
    /// transport may need its events before it exists).
    public func events(for link: @escaping () -> RadioLink?) -> RadioEvents {
        let e = Events(multi: self, link: link)
        lock.lock(); retained.append(e); lock.unlock()
        return e
    }

    func up(_ link: RadioLink, _ peer: UInt64) {
        lock.lock()
        var id = peer
        if let o = toLocal[peer], o.link !== link {
            id = nextAlias
            nextAlias += 1
        }
        toLocal[id] = (link, peer)
        toCombined[ObjectIdentifier(link), default: [:]][peer] = id
        lock.unlock()
        mesh?.neighbourUp(id)
    }

    func down(_ link: RadioLink, _ peer: UInt64) {
        lock.lock()
        guard let id = toCombined[ObjectIdentifier(link)]?.removeValue(forKey: peer) else { lock.unlock(); return }
        toLocal.removeValue(forKey: id)
        lock.unlock()
        mesh?.neighbourDown(id)
    }

    func frame(_ link: RadioLink, _ peer: UInt64, _ frame: Data) {
        lock.lock()
        let id = toCombined[ObjectIdentifier(link)]?[peer]
        lock.unlock()
        if let id { mesh?.frame(from: id, frame) }
    }

    public func send(peer: UInt64, frame: Data) {
        lock.lock()
        let target = toLocal[peer]
        lock.unlock()
        if let t = target { t.link.send(peer: t.id, frame: frame) }
    }

    /// Neighbours per transport, for display.
    public func neighbours(of link: RadioLink) -> Int {
        lock.lock(); defer { lock.unlock() }
        return toLocal.values.filter { $0.link === link }.count
    }
}
