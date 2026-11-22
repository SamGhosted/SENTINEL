package org.sentinel.app.radio

import android.annotation.SuppressLint
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.pm.PackageManager
import android.net.wifi.aware.AttachCallback
import android.net.wifi.aware.DiscoverySessionCallback
import android.net.wifi.aware.PeerHandle
import android.net.wifi.aware.PublishConfig
import android.net.wifi.aware.PublishDiscoverySession
import android.net.wifi.aware.SubscribeConfig
import android.net.wifi.aware.SubscribeDiscoverySession
import android.net.wifi.aware.WifiAwareManager
import android.net.wifi.aware.WifiAwareSession
import android.os.Build
import android.os.Handler
import android.os.Looper
import java.security.SecureRandom
import java.util.concurrent.ConcurrentHashMap
import org.sentinel.core.FrameChunker
import org.sentinel.core.RadioEvents
import org.sentinel.core.RadioLink
import org.sentinel.core.Reassembler

/**
 * Wi-Fi Aware (Neighbor Awareness Networking) transport for the mesh, next
 * to Bluetooth LE: phones discover each other with no access point and no
 * Internet, at a longer range than Bluetooth on most devices.
 *
 * Like [BleRadio] it carries **opaque frames** produced by the Rust core
 * (already encrypted or signed): it never sees content. Frames travel as
 * discovery messages (no data path, no IP): small, but enough for the
 * mesh's fixed-size frames once split by [FrameChunker].
 *
 * Privacy: Android 13+ only, with NEARBY_WIFI_DEVICES declared
 * "neverForLocation" — on older versions Wi-Fi Aware would require the
 * precise location permission, which SENTINEL does not ask for; those
 * phones keep Bluetooth only. No service-specific information identifies
 * the user; link ids are random per session.
 */
@SuppressLint("MissingPermission") // Requested by MainActivity before start().
class WifiAwareRadio(private val context: Context, private val events: RadioEvents) : RadioLink {
    companion object {
        const val SERVICE = "sentinel-mesh"

        /** Whether this phone can run the transport without extra permissions. */
        fun supported(context: Context): Boolean =
            Build.VERSION.SDK_INT >= 33 && context.packageManager.hasSystemFeature(PackageManager.FEATURE_WIFI_AWARE)
    }

    private val manager = context.getSystemService(WifiAwareManager::class.java)
    private val handler = Handler(Looper.getMainLooper())
    private val random = SecureRandom()
    private val reassembler = Reassembler()
    private var session: WifiAwareSession? = null
    private var publish: PublishDiscoverySession? = null
    private var subscribe: SubscribeDiscoverySession? = null
    private var nextFrame = 0
    private var nextMessage = 0
    // Discovery message size limit (255 bytes on most chips; read from the
    // characteristics when available).
    private var capacity = 255

    // A PeerHandle is only valid in the session that saw it: each neighbour
    // remembers whether it was seen by the publish or the subscribe session.
    private val byHandle = ConcurrentHashMap<PeerHandle, Long>()
    private val byId = ConcurrentHashMap<Long, PeerHandle>()
    private val viaPublish = ConcurrentHashMap<Long, Boolean>()
    private val lastSeen = ConcurrentHashMap<Long, Long>()

    private val availability = object : BroadcastReceiver() {
        override fun onReceive(c: Context, i: Intent) {
            if (manager?.isAvailable == true) attach() else detach()
        }
    }

    fun start() {
        if (!supported(context) || manager == null) return
        context.registerReceiver(availability, IntentFilter(WifiAwareManager.ACTION_WIFI_AWARE_STATE_CHANGED))
        if (manager.isAvailable) attach()
        handler.postDelayed(expiry, 15_000)
    }

    fun stop() {
        runCatching { context.unregisterReceiver(availability) }
        handler.removeCallbacks(expiry)
        detach()
    }

    private fun attach() {
        if (session != null) return
        manager?.characteristics?.let { capacity = minOf(it.maxServiceSpecificInfoLength, 255).coerceAtLeast(64) }
        manager?.attach(object : AttachCallback() {
            override fun onAttached(s: WifiAwareSession) {
                session = s
                s.publish(PublishConfig.Builder().setServiceName(SERVICE).build(), Callback(publishSide = true), handler)
                s.subscribe(SubscribeConfig.Builder().setServiceName(SERVICE).build(), Callback(publishSide = false), handler)
            }
        }, handler)
    }

    private fun detach() {
        publish?.close(); subscribe?.close(); session?.close()
        publish = null; subscribe = null; session = null
        for (id in byId.keys.toList()) down(id)
    }

    private fun idFor(peer: PeerHandle, publishSide: Boolean): Long =
        byHandle[peer] ?: random.nextLong().also { id ->
            byHandle[peer] = id
            byId[id] = peer
            viaPublish[id] = publishSide
            events.onNeighbourUp(id)
        }

    private fun down(id: Long) {
        val h = byId.remove(id) ?: return
        byHandle.remove(h)
        viaPublish.remove(id)
        lastSeen.remove(id)
        events.onNeighbourDown(id)
    }

    // A neighbour silent for two minutes is gone (discovery has no "lost").
    private val expiry = object : Runnable {
        override fun run() {
            val now = System.currentTimeMillis()
            lastSeen.filterValues { now - it > 120_000 }.keys.forEach(::down)
            handler.postDelayed(this, 15_000)
        }
    }

    private inner class Callback(private val publishSide: Boolean) : DiscoverySessionCallback() {
        override fun onPublishStarted(s: PublishDiscoverySession) { publish = s }
        override fun onSubscribeStarted(s: SubscribeDiscoverySession) { subscribe = s }

        override fun onServiceDiscovered(peer: PeerHandle, info: ByteArray?, filter: MutableList<ByteArray>?) {
            val id = idFor(peer, publishSide)
            lastSeen[id] = System.currentTimeMillis()
        }

        override fun onMessageReceived(peer: PeerHandle, message: ByteArray) {
            val id = idFor(peer, publishSide)
            lastSeen[id] = System.currentTimeMillis()
            reassembler.add(id, message, System.currentTimeMillis())?.let { events.onFrame(id, it) }
        }
    }

    override fun send(peer: Long, frame: ByteArray) {
        val h = byId[peer] ?: return
        val s = (if (viaPublish[peer] == true) publish else subscribe) ?: return
        handler.post {
            val fid = nextFrame++ and 0xffff
            runCatching {
                for (chunk in FrameChunker.split(fid, frame, capacity)) {
                    s.sendMessage(h, nextMessage++, chunk)
                }
            }
        }
    }
}
