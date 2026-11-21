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
    /// Country packs: verified against the embedded roots, counter in the encrypted store.
    public let packs: PackStore
    public private(set) var packContents = PackContents()

    private init(device: SentinelDevice, verifier: AlertVerifier, radio: RadioLink, clock: Clock,
                 packDir: String, roots: [String]) throws {
        self.device = device
        packs = try PackStore(device: device, dir: packDir, roots: roots)
        self.verifier = verifier
        self.clock = clock
        alerts = AlertFeed(verifier: verifier, clock: clock)
        mesh = MeshController(node: try device.meshNode(verifier: verifier), radio: radio, device: device,
                              feed: alerts, conversations: conversations, clock: clock)
        // Conversations survive restarts: they come from the encrypted store.
        mesh.reloadHistory()
        refreshPacks()
    }

    /// Applies the installed packs: alert issuer certificates to the
    /// verifier, emergency numbers and documents to the UI.
    public func refreshPacks() {
        var c = PackContents()
        c.installed = (try? packs.installed()) ?? []
        for p in c.installed {
            guard let core = try? packs.core(country: p.country) else { continue }
            core.issuerCerts.forEach { try? verifier.addCertificate(cert: $0) }
            // Signed by the root, checked by the core; an older list is ignored.
            if let list = core.alertRevocation { _ = try? verifier.applyRevocation(list: list) }
            for n in core.emergency where !c.emergency.contains(where: { $0.number == n.number }) {
                c.emergency.append(n)
            }
            c.documents += (try? packs.documents(country: p.country)) ?? []
        }
        packContents = c
    }

    /// Downloads (or updates) the pack of `country`. Blocking: call off the main thread.
    public func downloadPack(server: PackServer, country: String) -> PackResult {
        guard let signed = server.manifest(country: country) else { return .unreachable }
        do {
            _ = try packs.offer(manifest: signed, now: clock.now())
            let p = try packs.install(country: country, fetcher: server)
            refreshPacks()
            return .installed(country: p.country, version: p.version)
        } catch { return packRefusal(error) }
    }

    /// Installs a pack file received offline (untrusted, verified like a download).
    public func installPackFile(path: String) -> PackResult {
        do {
            let p = try packs.installBundle(path: path, now: clock.now())
            refreshPacks()
            return .installed(country: p.country, version: p.version)
        } catch { return packRefusal(error) }
    }

    /// The offline map of the first installed pack that has one, with the
    /// family's meeting points and the approximate position drawn above.
    /// Every source is a local file. Nil: no map in the installed packs.
    public func offlineMap(meetingPoints: [MapPoint], highContrast: Bool = false) -> OfflineMap? {
        var overlays: [MapOverlay] = []
        if !meetingPoints.isEmpty {
            overlays.append(MapOverlay(id: "meeting", color: "#0b4f8a", geojson: pointsGeoJSON(meetingPoints)))
        }
        if let p = position {
            overlays.append(MapOverlay(id: "me", color: "#d1242f", geojson: pointsGeoJSON([MapPoint(lat: p.lat, lon: p.lon, name: "")])))
        }
        for p in packContents.installed {
            guard let info = (try? packs.mapInfo(country: p.country)) ?? nil,
                  let style = (try? packs.mapStyle(country: p.country, overlays: overlays, highContrast: highContrast)) ?? nil
            else { continue }
            return OfflineMap(country: p.country, info: info, styleJSON: style)
        }
        return nil
    }

    /// Writes the installed pack of `country` as one file, to share offline.
    public func exportPackFile(country: String, path: String) throws {
        try packs.exportBundle(country: country, path: path)
    }

    /// On the owner's phone: registers a device of ours scanned in person and catches it up.
    @discardableResult
    public func addOwnDevice(qr: Data) throws -> String {
        let d = try device.addOwnDevice(deviceQr: qr)
        try mesh.sendCopies(try device.catchUp(device: d, now: clock.now()))
        return d
    }

    /// On a new device: links it to its owner's phone, scanned in person.
    @discardableResult
    public func linkToOwner(qr: Data) throws -> String { try device.linkToOwner(ownerQr: qr) }

    /// Opens (or creates) the installation in `dir`.
    public static func open(dir: String, vault: NativeVault, roots: [String], radio: RadioLink,
                            clock: Clock = SystemClock()) throws -> SentinelApp {
        try SentinelApp(device: try SentinelDevice.open(dir: dir, vault: vault),
                        verifier: try AlertVerifier(roots: roots), radio: radio, clock: clock,
                        packDir: dir + "/packs", roots: roots)
    }

    /// In-memory installation (previews, tests).
    public static func ephemeral(roots: [String], radio: RadioLink, clock: Clock = SystemClock()) throws -> SentinelApp {
        let tmp = FileManager.default.temporaryDirectory
            .appendingPathComponent("sentinel-packs-" + UUID().uuidString).path
        return try SentinelApp(device: try SentinelDevice.ephemeral(), verifier: try AlertVerifier(roots: roots),
                               radio: radio, clock: clock, packDir: tmp, roots: roots)
    }

    /// Last approximate position from the phone (never leaves it).
    public private(set) var position: (lat: Double, lon: Double)?

    /// Updates the approximate position: alerts are then filtered by zone on
    /// the phone (an unknown position never hides an alert). Invalid values
    /// are ignored.
    public func setPosition(lat: Double, lon: Double) {
        guard lat.isFinite, lon.isFinite, (-90...90).contains(lat), (-180...180).contains(lon) else { return }
        position = (lat, lon)
        alerts.setPosition(lat: lat, lon: lon)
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
