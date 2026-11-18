package org.sentinel.core

import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import org.sentinel.core.ffi.CommunityCluster
import org.sentinel.core.ffi.CommunityFeed
import org.sentinel.core.ffi.MeshAction
import org.sentinel.core.ffi.MeshNode
import org.sentinel.core.ffi.OutgoingCopy
import org.sentinel.core.ffi.SentinelDevice
import org.sentinel.core.ffi.SosInfo

/** Mesh priority classes (same as the Rust core). */
object Priority {
    const val ALERT: UByte = 0u
    const val SOS: UByte = 1u
    const val FAMILY: UByte = 2u
    const val OTHER: UByte = 3u
    /** COMMUNITY local reports: broadcast, never vital, always unverified. */
    const val COMMUNITY: UByte = 5u
}

/**
 * Drives the Rust mesh node from radio events and executes its actions:
 * frames go to the radio, delivered bundles to the alert feed (verified
 * locally), the SOS list (signature checked, shown once) or the messenger
 * (end-to-end decrypted, receipts sent back through the mesh).
 */
class MeshController(
    private val node: MeshNode,
    private val radio: RadioLink,
    private val device: SentinelDevice,
    private val feed: AlertFeed,
    private val conversations: Conversations,
    private val clock: Clock,
) : RadioEvents {
    private val bundleToMessage = HashMap<String, String>()
    private val sosState = MutableStateFlow<List<SosInfo>>(emptyList())
    val sos: StateFlow<List<SosInfo>> = sosState.asStateFlow()
    private val neighbourIds = HashSet<Long>()
    private val neighbourCount = MutableStateFlow(0)
    /** Phones currently in radio range (shown to the user). */
    val neighbours: StateFlow<Int> = neighbourCount.asStateFlow()
    private val relayModeState = MutableStateFlow("active")
    /** "active", "eco" or "off" (battery). */
    val relayMode: StateFlow<String> = relayModeState.asStateFlow()

    private val community = CommunityFeed()
    private val communityState = MutableStateFlow<List<CommunityCluster>>(emptyList())
    /** COMMUNITY reports nearby, grouped by area and category (always unverified). */
    val communityReports: StateFlow<List<CommunityCluster>> = communityState.asStateFlow()
    // Pseudonymous author key, new at each start: reports of different days
    // cannot be linked to one phone.
    private val authorSeed = ByteArray(32).also { java.security.SecureRandom().nextBytes(it) }

    /** Message ids from bundles that could not be decrypted (diagnostics). */
    var dropped: Int = 0
        private set

    @Synchronized
    override fun onNeighbourUp(peer: Long) {
        neighbourIds += peer
        neighbourCount.value = neighbourIds.size
        run(node.neighbourUp(peer.toULong(), clock.now().u()))
    }

    @Synchronized
    override fun onNeighbourDown(peer: Long) {
        neighbourIds -= peer
        neighbourCount.value = neighbourIds.size
        node.neighbourDown(peer.toULong())
    }

    @Synchronized
    override fun onFrame(from: Long, frame: ByteArray) =
        run(node.frame(from.toULong(), frame, clock.now().u()))

    /** Periodic timer (every few seconds). */
    @Synchronized
    fun tick() {
        run(node.tick(clock.now().u()))
        device.tick(clock.now().u())
        feed.expire()
        communityState.value = community.view(clock.now().u())
    }

    /** Battery level: below the threshold only alerts and SOS are relayed. */
    fun setBattery(pct: Int) = node.setBattery(pct.coerceIn(0, 100).toUByte())

    /** "active", "eco" or "off". */
    fun setRelayMode(mode: String) {
        node.setRelayMode(mode)
        relayModeState.value = mode
    }

    /** Sends a text to a contact (every device of the person). */
    @Synchronized
    fun sendText(to: String, body: String): String {
        val now = clock.now()
        val out = device.sendText(to, body, now.u())
        conversations.add(ChatMessage(out.id, to, outgoing = true, body = body, sentAt = now))
        for (c in out.copies) originate(c, Priority.FAMILY, out.id)
        return out.id
    }

    /** Broadcasts a signed SOS (position optional). */
    @Synchronized
    fun sendSos(text: String, lat: Double = Double.NaN, lon: Double = Double.NaN) {
        val now = clock.now()
        val payload = device.sos(text, lat, lon, now.u())
        run(node.originate(Priority.SOS, ByteArray(0), payload, 6uL * 3600uL, now.u()).actions)
    }

    /**
     * Broadcasts a COMMUNITY report (category: flooding, blocked_road,
     * fire_smoke, need_help, resources, other). The position is rounded
     * (~100 m) by the core. Returns false if the report is refused.
     */
    @Synchronized
    fun reportCommunity(category: String, text: String, lat: Double, lon: Double): Boolean {
        val now = clock.now().u()
        val raw = try {
            org.sentinel.core.ffi.communityReport(authorSeed, now, lat, lon, category, text)
        } catch (e: org.sentinel.core.ffi.FfiException) {
            return false
        }
        if (community.receive(raw, now) != "kept") return false
        communityState.value = community.view(now)
        run(node.originate(Priority.COMMUNITY, ByteArray(0), raw, 24uL * 3600uL, now).actions)
        return true
    }

    /** Relays a verified alert envelope into the mesh (refused if invalid). */
    @Synchronized
    fun relayAlert(envelope: ByteArray): Boolean {
        val v = feed.ingest(envelope)
        if (!v.mayRelay) return false
        run(node.originate(Priority.ALERT, ByteArray(0), envelope, 12uL * 3600uL, clock.now().u()).actions)
        return true
    }

    /** Sends prepared end-to-end encrypted copies (catch-up, announcements). */
    @Synchronized
    fun sendCopies(copies: List<OutgoingCopy>) {
        for (c in copies) originate(c, Priority.FAMILY, null)
    }

    private fun originate(c: OutgoingCopy, p: UByte, messageId: String?) {
        val o = node.originate(p, c.tag, c.wire, 7uL * 86400uL, clock.now().u())
        if (messageId != null) {
            bundleToMessage[o.id.hex()] = messageId
            device.markInTransit(messageId)
            conversations.setStatus(messageId, device.messageStatus(messageId))
        }
        run(o.actions)
    }

    private fun run(actions: List<MeshAction>) {
        for (a in actions) when (a) {
            is MeshAction.Send -> radio.send(a.to.toLong(), a.frame)
            is MeshAction.Deliver -> deliver(a.priority, a.payload)
            is MeshAction.RelayAcked -> bundleToMessage[a.id.hex()]?.let {
                device.markRelayAcked(it)
                conversations.setStatus(it, device.messageStatus(it))
            }
            is MeshAction.Expired -> bundleToMessage.remove(a.id.hex())?.let {
                conversations.setStatus(it, device.messageStatus(it))
            }
            is MeshAction.Quarantined -> Unit
        }
    }

    private fun deliver(priority: UByte, payload: ByteArray) {
        val now = clock.now().u()
        when (priority) {
            Priority.ALERT -> feed.ingest(payload)
            Priority.SOS -> device.openSos(payload, now)?.let { s -> sosState.value = sosState.value + s }
            Priority.COMMUNITY -> if (community.receive(payload, now) == "kept") communityState.value = community.view(now)
            else -> {
                val ev = try {
                    device.receive(payload, now)
                } catch (e: org.sentinel.core.ffi.FfiException) {
                    dropped++
                    return
                }
                when (ev.kind) {
                    "text" -> conversations.add(ChatMessage(ev.id, ev.from, false, ev.body, ev.sentAt.toLong()))
                    "sent-elsewhere" -> conversations.add(ChatMessage(ev.id, ev.peer, true, ev.body, ev.sentAt.toLong(), "sent-elsewhere"))
                    "delivered" -> conversations.setStatus(ev.id, device.messageStatus(ev.id))
                    "history-synced" -> conversations.load(device.history("", HISTORY_SHOWN)) { device.messageStatus(it) }
                }
                ev.reply?.let { originate(it, Priority.FAMILY, null) }
            }
        }
    }
}

/** Messages loaded in the UI from the stored history. */
const val HISTORY_SHOWN: UInt = 2000u

internal fun ByteArray.hex(): String = joinToString("") { "%02x".format(it) }

internal fun String.unhex(): ByteArray = chunked(2).map { it.toInt(16).toByte() }.toByteArray()
