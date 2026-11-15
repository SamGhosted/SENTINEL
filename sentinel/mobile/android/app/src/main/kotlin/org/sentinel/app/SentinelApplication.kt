package org.sentinel.app

import android.app.Application
import org.sentinel.app.platform.KeystoreVault
import org.sentinel.core.ForwardingRadio
import org.sentinel.core.SentinelApp

/** Opens the installation once per process. */
class SentinelApplication : Application() {
    /** Radio indirection: the BLE radio is created by the mesh service. */
    val radio = ForwardingRadio()

    /** `null` if the store cannot be opened (keystore unavailable). */
    var app: SentinelApp? = null
        private set

    /** Public root keys embedded in the app (assets/roots.txt). */
    val roots: List<String> by lazy {
        assets.open("roots.txt").bufferedReader().readLines()
            .map { it.trim() }
            .filter { it.isNotEmpty() && !it.startsWith("#") }
    }

    override fun onCreate() {
        super.onCreate()
        app = runCatching {
            SentinelApp.open(filesDir.resolve("sentinel").path, KeystoreVault(), roots, radio)
        }.getOrNull()
    }
}
