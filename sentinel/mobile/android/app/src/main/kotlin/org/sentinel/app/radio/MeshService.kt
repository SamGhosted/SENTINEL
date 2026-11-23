package org.sentinel.app.radio

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.Service
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.pm.ServiceInfo
import android.os.BatteryManager
import android.os.Build
import android.os.Handler
import android.os.IBinder
import android.os.Looper
import org.sentinel.app.R
import org.sentinel.app.SentinelApplication
import org.sentinel.core.MultiRadio

/**
 * Foreground service that keeps the mesh running: BLE radio, periodic
 * timer, battery level (below the threshold only alerts and SOS are
 * relayed — enforced by the Rust core).
 */
class MeshService : Service() {
    private val handler = Handler(Looper.getMainLooper())
    private var radio: BleRadio? = null
    private var wifi: WifiAwareRadio? = null
    private val tick = object : Runnable {
        override fun run() {
            (application as SentinelApplication).app?.mesh?.tick()
            handler.postDelayed(this, 5_000)
        }
    }
    private val battery = object : BroadcastReceiver() {
        override fun onReceive(c: Context, i: Intent) {
            val level = i.getIntExtra(BatteryManager.EXTRA_LEVEL, -1)
            val scale = i.getIntExtra(BatteryManager.EXTRA_SCALE, 100)
            if (level >= 0 && scale > 0) {
                (application as SentinelApplication).app?.mesh?.setBattery(level * 100 / scale)
            }
        }
    }

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        val app = (application as SentinelApplication).app ?: return START_NOT_STICKY.also { stopSelf() }
        val nm = getSystemService(NotificationManager::class.java)
        nm.createNotificationChannel(
            NotificationChannel("mesh", getString(R.string.notif_channel), NotificationManager.IMPORTANCE_LOW),
        )
        val n = Notification.Builder(this, "mesh")
            .setContentTitle(getString(R.string.app_name))
            .setContentText(getString(R.string.notif_relaying))
            .setSmallIcon(android.R.drawable.stat_sys_data_bluetooth)
            .setOngoing(true)
            .build()
        if (Build.VERSION.SDK_INT >= 29) {
            startForeground(1, n, ServiceInfo.FOREGROUND_SERVICE_TYPE_CONNECTED_DEVICE)
        } else {
            startForeground(1, n)
        }
        if (radio == null) {
            // Bluetooth LE always; Wi-Fi Aware too where the phone supports it
            // without the location permission (Android 13+). The combiner
            // sends each frame back through the transport of its neighbour.
            val multi = MultiRadio(app.mesh)
            var ble: BleRadio? = null
            ble = BleRadio(this, multi.eventsLater { ble!! })
            radio = ble
            (application as SentinelApplication).radio.target = multi
            ble.start()
            if (WifiAwareRadio.supported(this)) {
                var aware: WifiAwareRadio? = null
                aware = WifiAwareRadio(this, multi.eventsLater { aware!! })
                wifi = aware
                aware.start()
            }
            registerReceiver(battery, IntentFilter(Intent.ACTION_BATTERY_CHANGED))
            handler.post(tick)
        }
        return START_STICKY
    }

    override fun onDestroy() {
        handler.removeCallbacks(tick)
        runCatching { unregisterReceiver(battery) }
        radio?.stop()
        wifi?.stop()
        wifi = null
        (application as SentinelApplication).radio.target = null
        radio = null
        super.onDestroy()
    }
}
