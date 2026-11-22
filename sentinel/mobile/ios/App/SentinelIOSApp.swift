import SentinelFFI
import SentinelKit
import SwiftUI

/// Holds the installation for the whole process.
@MainActor
final class AppModel: ObservableObject {
    let radio = ForwardingRadio()
    let app: SentinelApp?
    let roots: [String]
    private var ble: BLERadio?
    private var multi: MultiRadio?
    private var multipeer: MultipeerRadio?
    private var position: PositionWatcher?
    private var timer: Timer?

    init() {
        let url = Bundle.main.url(forResource: "roots", withExtension: "txt")
        roots = ((url.flatMap { try? String(contentsOf: $0, encoding: .utf8) }) ?? "")
            .split(separator: "\n").map { $0.trimmingCharacters(in: .whitespaces) }
            .filter { !$0.isEmpty && !$0.hasPrefix("#") }
        let dir = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask)[0]
            .appendingPathComponent("sentinel")
        app = try? SentinelApp.open(dir: dir.path, vault: KeychainVault(), roots: roots, radio: radio)
        // The database is excluded from iCloud/iTunes backups: its key is bound to this device.
        var u = dir
        var values = URLResourceValues()
        values.isExcludedFromBackup = true
        try? u.setResourceValues(values)
    }

    func startMesh() {
        guard let app, ble == nil else { return }
        // CoreBluetooth and Multipeer Connectivity; the combiner sends each
        // frame back through the transport of its neighbour.
        let multi = MultiRadio(mesh: app.mesh)
        var b: BLERadio?
        b = BLERadio(events: multi.events { b })
        var m: MultipeerRadio?
        m = MultipeerRadio(events: multi.events { m })
        m?.start()
        self.multi = multi
        self.multipeer = m
        radio.target = multi
        ble = b
        let p = PositionWatcher(app: app)
        p.start()
        position = p
        UIDevice.current.isBatteryMonitoringEnabled = true
        timer = Timer.scheduledTimer(withTimeInterval: 5, repeats: true) { _ in
            Task { @MainActor in
                app.mesh.tick()
                let level = UIDevice.current.batteryLevel
                if level >= 0 { app.mesh.setBattery(Int(level * 100)) }
            }
        }
    }
}

@main
struct SentinelIOSApp: App {
    @StateObject private var model = AppModel()

    var body: some Scene {
        WindowGroup {
            RootView(model: model).onAppear { model.startMesh() }
        }
    }
}
