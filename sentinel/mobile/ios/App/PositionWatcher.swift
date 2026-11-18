import CoreLocation
import SentinelKit

/// Approximate position (reduced accuracy, ~1–3 km) for the zone filtering
/// of alerts and to locate a COMMUNITY report. It stays on the phone; a
/// report carries it rounded (~100 m) only when the user sends one.
/// Refusing it changes nothing else: alerts are then never hidden by zone.
final class PositionWatcher: NSObject, CLLocationManagerDelegate {
    private let manager = CLLocationManager()
    private let app: SentinelApp

    init(app: SentinelApp) {
        self.app = app
        super.init()
        manager.delegate = self
        manager.desiredAccuracy = kCLLocationAccuracyReduced
        manager.distanceFilter = 500
    }

    func start() {
        manager.requestWhenInUseAuthorization()
    }

    func locationManagerDidChangeAuthorization(_ m: CLLocationManager) {
        switch m.authorizationStatus {
        case .authorizedWhenInUse, .authorizedAlways: m.startUpdatingLocation()
        default: m.stopUpdatingLocation()
        }
    }

    func locationManager(_ m: CLLocationManager, didUpdateLocations locations: [CLLocation]) {
        guard let l = locations.last else { return }
        app.setPosition(lat: l.coordinate.latitude, lon: l.coordinate.longitude)
    }

    func locationManager(_ m: CLLocationManager, didFailWithError error: Error) {}
}
