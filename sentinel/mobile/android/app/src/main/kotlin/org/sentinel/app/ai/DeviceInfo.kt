package org.sentinel.app.ai

import android.app.ActivityManager
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.os.BatteryManager
import android.os.StatFs
import org.sentinel.core.ffi.DeviceCapabilities

/** What the core needs to decide whether the model may be downloaded now. */
fun deviceCapabilities(context: Context): DeviceCapabilities {
    val mem = ActivityManager.MemoryInfo().also { context.getSystemService(ActivityManager::class.java).getMemoryInfo(it) }
    val free = StatFs(context.filesDir.path).availableBytes / (1024 * 1024)
    val battery = context.registerReceiver(null, IntentFilter(Intent.ACTION_BATTERY_CHANGED))
    val level = battery?.let { b ->
        val l = b.getIntExtra(BatteryManager.EXTRA_LEVEL, -1)
        val s = b.getIntExtra(BatteryManager.EXTRA_SCALE, 100)
        if (l < 0) 0 else l * 100 / s
    } ?: 0
    val plugged = (battery?.getIntExtra(BatteryManager.EXTRA_PLUGGED, 0) ?: 0) != 0
    val cm = context.getSystemService(ConnectivityManager::class.java)
    val caps = cm?.getNetworkCapabilities(cm.activeNetwork)
    val unmetered = caps?.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_METERED) == true
    return DeviceCapabilities(
        (mem.totalMem / (1024 * 1024)).toUInt(), free.coerceAtMost(UInt.MAX_VALUE.toLong()).toUInt(),
        Runtime.getRuntime().availableProcessors().toUInt(), level.coerceIn(0, 100).toUByte(), plugged, unmetered,
    )
}
