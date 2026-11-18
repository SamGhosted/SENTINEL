package org.sentinel.app.platform

import android.annotation.SuppressLint
import android.content.Context
import android.location.Location
import android.location.LocationListener
import android.location.LocationManager
import android.os.Looper
import org.sentinel.core.SentinelApp

/**
 * Approximate position (network or passive provider, ~1 km, no Google
 * services) for the zone filtering of alerts and to locate a COMMUNITY
 * report. The position stays on the phone: the app has no INTERNET
 * permission, and a report carries it rounded (~100 m) only when the user
 * sends one. Updates are rare (10 min or 500 m) to save the battery.
 */
@SuppressLint("MissingPermission") // started only once ACCESS_COARSE_LOCATION is granted
class PositionWatcher(context: Context, private val app: SentinelApp) : LocationListener {
    private val lm = context.getSystemService(LocationManager::class.java)

    fun start() {
        val m = lm ?: return
        val providers = m.getProviders(true).filter { it == LocationManager.NETWORK_PROVIDER || it == LocationManager.PASSIVE_PROVIDER }
        providers.mapNotNull { runCatching { m.getLastKnownLocation(it) }.getOrNull() }
            .maxByOrNull { it.time }?.let(::onLocationChanged)
        for (p in providers) {
            runCatching { m.requestLocationUpdates(p, 10 * 60_000L, 500f, this, Looper.getMainLooper()) }
        }
    }

    fun stop() {
        runCatching { lm?.removeUpdates(this) }
    }

    override fun onLocationChanged(location: Location) = app.setPosition(location.latitude, location.longitude)
}
