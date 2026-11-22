package org.sentinel.app

import android.Manifest
import android.content.Intent
import android.os.Build
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.result.contract.ActivityResultContracts
import org.sentinel.app.platform.PositionWatcher
import org.sentinel.app.radio.MeshService
import org.sentinel.app.ui.SentinelRoot
import org.sentinel.app.ui.SentinelTheme

class MainActivity : ComponentActivity() {
    private val permissions = registerForActivityResult(ActivityResultContracts.RequestMultiplePermissions()) { granted ->
        if (granted.values.all { it }) startForegroundService(Intent(this, MeshService::class.java))
        // Optional: an approximate position for the alert zones. Refusing it
        // changes nothing else (alerts are then never hidden by zone).
        positionPermission.launch(Manifest.permission.ACCESS_COARSE_LOCATION)
    }
    private var watcher: PositionWatcher? = null
    private val positionPermission = registerForActivityResult(ActivityResultContracts.RequestPermission()) { ok ->
        val app = (application as SentinelApplication).app
        if (ok && app != null && watcher == null) watcher = PositionWatcher(this, app).also { it.start() }
    }

    override fun onDestroy() {
        watcher?.stop()
        watcher = null
        super.onDestroy()
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val sentinel = application as SentinelApplication
        setContent { SentinelTheme { SentinelRoot(sentinel) } }
        permissions.launch(
            if (Build.VERSION.SDK_INT >= 31) {
                arrayOf(
                    Manifest.permission.BLUETOOTH_SCAN,
                    Manifest.permission.BLUETOOTH_ADVERTISE,
                    Manifest.permission.BLUETOOTH_CONNECT,
                ) + if (Build.VERSION.SDK_INT >= 33) {
                    // NEARBY_WIFI_DEVICES: Wi-Fi Aware, second mesh transport (never for location).
                    arrayOf(Manifest.permission.POST_NOTIFICATIONS, Manifest.permission.NEARBY_WIFI_DEVICES)
                } else {
                    emptyArray()
                }
            } else {
                arrayOf(Manifest.permission.ACCESS_FINE_LOCATION)
            },
        )
    }
}
