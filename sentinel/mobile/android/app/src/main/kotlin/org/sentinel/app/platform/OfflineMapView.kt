package org.sentinel.app.platform

import android.content.Context
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.remember
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.viewinterop.AndroidView
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleEventObserver
import androidx.lifecycle.compose.LocalLifecycleOwner
import org.maplibre.android.MapLibre
import org.maplibre.android.camera.CameraPosition
import org.maplibre.android.geometry.LatLng
import org.maplibre.android.geometry.LatLngBounds
import org.maplibre.android.maps.MapView
import org.maplibre.android.maps.Style
import org.sentinel.app.SentinelApplication
import org.sentinel.core.OfflineMap

/**
 * Whether the native map renderer can run: in the app, yes; under JVM UI
 * tests (Robolectric, plain Application) the native library is absent and
 * the simple drawing is shown instead.
 */
fun nativeMapAvailable(context: Context): Boolean = context.applicationContext is SentinelApplication

/**
 * The country pack's offline map (MapLibre Native). The style comes from the
 * core and names local files only; the camera is kept inside the map's
 * bounds and zoom range.
 */
@Composable
fun OfflineMapView(map: OfflineMap, modifier: Modifier = Modifier) {
    val context = LocalContext.current
    val lifecycle = LocalLifecycleOwner.current.lifecycle
    val view = remember {
        MapLibre.getInstance(context.applicationContext)
        MapView(context).apply { onCreate(null) }
    }
    DisposableEffect(lifecycle, view) {
        val observer = LifecycleEventObserver { _, e ->
            when (e) {
                Lifecycle.Event.ON_START -> view.onStart()
                Lifecycle.Event.ON_RESUME -> view.onResume()
                Lifecycle.Event.ON_PAUSE -> view.onPause()
                Lifecycle.Event.ON_STOP -> view.onStop()
                else -> {}
            }
        }
        lifecycle.addObserver(observer)
        onDispose {
            lifecycle.removeObserver(observer)
            view.onPause(); view.onStop(); view.onDestroy()
        }
    }
    AndroidView({ view }, modifier) { v ->
        // Re-applied only when the style changes (overlays, contrast); the
        // camera is placed once, on the map's own centre.
        if (v.tag == map.styleJson) return@AndroidView
        val first = v.tag == null
        v.tag = map.styleJson
        v.getMapAsync { m ->
            val i = map.info
            m.setStyle(Style.Builder().fromJson(map.styleJson))
            m.setMinZoomPreference(i.minZoom.toDouble())
            m.setMaxZoomPreference(i.maxZoom.toDouble())
            m.setLatLngBoundsForCameraTarget(LatLngBounds.from(i.north, i.east, i.south, i.west))
            if (first) {
                m.cameraPosition = CameraPosition.Builder()
                    .target(LatLng(i.centerLat, i.centerLon))
                    .zoom(i.centerZoom.toDouble().coerceIn(i.minZoom.toDouble(), i.maxZoom.toDouble()))
                    .build()
            }
        }
    }
}
