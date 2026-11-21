import MapLibre
import SentinelKit
import SwiftUI

/// The country pack's offline map (MapLibre Native, D55). The style comes
/// from the core and names local files only; it is written to a temporary
/// file because MapLibre loads a style from a URL.
struct OfflineMapView: UIViewRepresentable {
    let map: OfflineMap

    final class Coordinator {
        var applied: String?
    }

    func makeCoordinator() -> Coordinator { Coordinator() }

    func makeUIView(context: Context) -> MLNMapView {
        let v = MLNMapView(frame: .zero)
        v.logoView.isHidden = false
        v.attributionButton.isHidden = false
        v.minimumZoomLevel = Double(map.info.minZoom)
        v.maximumZoomLevel = Double(map.info.maxZoom)
        v.setCenter(CLLocationCoordinate2D(latitude: map.info.centerLat, longitude: map.info.centerLon),
                    zoomLevel: Double(map.info.centerZoom), animated: false)
        return v
    }

    func updateUIView(_ v: MLNMapView, context: Context) {
        // Re-applied only when the style changes (overlays, contrast).
        guard context.coordinator.applied != map.styleJSON else { return }
        context.coordinator.applied = map.styleJSON
        let url = FileManager.default.temporaryDirectory.appendingPathComponent("sentinel-style.json")
        guard (try? Data(map.styleJSON.utf8).write(to: url, options: .atomic)) != nil else { return }
        v.styleURL = url
    }
}
