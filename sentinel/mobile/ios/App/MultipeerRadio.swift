import Foundation
import MultipeerConnectivity
import SentinelKit

/// Multipeer Connectivity transport for the mesh, next to CoreBluetooth:
/// iPhones nearby reach each other over peer-to-peer Wi-Fi (and Bluetooth)
/// with no access point and no Internet. It carries the core's opaque frames
/// (already encrypted or signed); the session is also encrypted.
///
/// Metadata minimization: the advertised peer name is random per session,
/// never the device name; no discovery info is published; link ids are
/// random. Invitations are accepted automatically: the mesh trusts no
/// neighbour anyway (every frame is verified by the core).
final class MultipeerRadio: NSObject, RadioLink {
    static let serviceType = "sentinel-mesh" // ≤ 15 characters: letters, digits, hyphens

    private weak var events: RadioEvents?
    private let me = MCPeerID(displayName: String(format: "s%08x", UInt32.random(in: 0...UInt32.max)))
    private var session: MCSession!
    private var advertiser: MCNearbyServiceAdvertiser!
    private var browser: MCNearbyServiceBrowser!
    private var ids: [MCPeerID: UInt64] = [:]
    private var peers: [UInt64: MCPeerID] = [:]
    private let lock = NSLock()

    init(events: RadioEvents) {
        self.events = events
        super.init()
        session = MCSession(peer: me, securityIdentity: nil, encryptionPreference: .required)
        session.delegate = self
        advertiser = MCNearbyServiceAdvertiser(peer: me, discoveryInfo: nil, serviceType: Self.serviceType)
        advertiser.delegate = self
        browser = MCNearbyServiceBrowser(peer: me, serviceType: Self.serviceType)
        browser.delegate = self
    }

    func start() {
        advertiser.startAdvertisingPeer()
        browser.startBrowsingForPeers()
    }

    func stop() {
        advertiser.stopAdvertisingPeer()
        browser.stopBrowsingForPeers()
        session.disconnect()
    }

    func send(peer: UInt64, frame: Data) {
        lock.lock()
        let p = peers[peer]
        lock.unlock()
        guard let p else { return }
        try? session.send(frame, toPeers: [p], with: .reliable)
    }

    private func id(for p: MCPeerID) -> UInt64? {
        lock.lock(); defer { lock.unlock() }
        return ids[p]
    }
}

extension MultipeerRadio: MCSessionDelegate {
    func session(_ session: MCSession, peer p: MCPeerID, didChange state: MCSessionState) {
        switch state {
        case .connected:
            lock.lock()
            let id = UInt64.random(in: 1...UInt64.max >> 1)
            ids[p] = id
            peers[id] = p
            lock.unlock()
            DispatchQueue.main.async { self.events?.neighbourUp(id) }
        case .notConnected:
            lock.lock()
            let id = ids.removeValue(forKey: p)
            if let id { peers.removeValue(forKey: id) }
            lock.unlock()
            if let id { DispatchQueue.main.async { self.events?.neighbourDown(id) } }
        default:
            break
        }
    }

    func session(_ session: MCSession, didReceive data: Data, fromPeer p: MCPeerID) {
        guard let id = id(for: p), data.count <= 64 * 1024 else { return }
        DispatchQueue.main.async { self.events?.frame(from: id, data) }
    }

    func session(_ session: MCSession, didReceive stream: InputStream, withName streamName: String, fromPeer peerID: MCPeerID) {}
    func session(_ session: MCSession, didStartReceivingResourceWithName resourceName: String, fromPeer peerID: MCPeerID, with progress: Progress) {}
    func session(_ session: MCSession, didFinishReceivingResourceWithName resourceName: String, fromPeer peerID: MCPeerID, at localURL: URL?, withError error: Error?) {}
}

extension MultipeerRadio: MCNearbyServiceAdvertiserDelegate {
    func advertiser(_ advertiser: MCNearbyServiceAdvertiser, didReceiveInvitationFromPeer peerID: MCPeerID,
                    withContext context: Data?, invitationHandler: @escaping (Bool, MCSession?) -> Void) {
        invitationHandler(session.connectedPeers.count < 7, session) // MCSession holds at most 8 peers
    }
}

extension MultipeerRadio: MCNearbyServiceBrowserDelegate {
    func browser(_ browser: MCNearbyServiceBrowser, foundPeer peerID: MCPeerID, withDiscoveryInfo info: [String: String]?) {
        // Only one side invites (the smaller name), to avoid crossed invitations.
        guard me.displayName < peerID.displayName, session.connectedPeers.count < 7 else { return }
        browser.invitePeer(peerID, to: session, withContext: nil, timeout: 20)
    }

    func browser(_ browser: MCNearbyServiceBrowser, lostPeer peerID: MCPeerID) {}
}
