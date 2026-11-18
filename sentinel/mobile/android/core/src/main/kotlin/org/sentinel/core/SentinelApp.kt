package org.sentinel.core

import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import org.sentinel.core.ffi.AlertVerifier
import org.sentinel.core.ffi.NativeVault
import org.sentinel.core.ffi.SentinelDevice

/**
 * Everything one installation needs, wired together. The native app
 * provides the storage directory, the hardware key vault, the embedded root
 * keys and the radio; everything security-relevant runs in the Rust core.
 */
/** An approximate position. */
data class Position(val lat: Double, val lon: Double)

class SentinelApp private constructor(
    val device: SentinelDevice,
    val verifier: AlertVerifier,
    radio: RadioLink,
    val clock: Clock,
) : AutoCloseable {
    val alerts = AlertFeed(verifier, clock)
    val conversations = Conversations()
    val mesh = MeshController(device.meshNode(verifier), radio, device, alerts, conversations, clock)

    init {
        // Conversations survive restarts: they come from the encrypted store.
        conversations.load(device.history("", HISTORY_SHOWN)) { device.messageStatus(it) }
    }

    private val positionState = MutableStateFlow<Position?>(null)
    /** Last approximate position from the phone (never leaves it). */
    val position: StateFlow<Position?> = positionState.asStateFlow()

    /**
     * Updates the approximate position: alerts are then filtered by zone on
     * the phone (an unknown position never hides an alert). Invalid values
     * are ignored.
     */
    fun setPosition(lat: Double, lon: Double) {
        if (!lat.isFinite() || !lon.isFinite() || lat !in -90.0..90.0 || lon !in -180.0..180.0) return
        positionState.value = Position(lat, lon)
        alerts.setPosition(lat, lon)
    }

    val fingerprint: String get() = device.fingerprint()

    /** On the owner's phone: registers a device of ours scanned in person and catches it up. */
    fun addOwnDevice(qr: ByteArray): String {
        val d = device.addOwnDevice(qr)
        mesh.sendCopies(device.catchUp(d, clock.now().u()))
        return d
    }

    /** On a new device: links it to its owner's phone, scanned in person. */
    fun linkToOwner(ownerQr: ByteArray): String = device.linkToOwner(ownerQr)

    /** QR payload of a fresh contact card. */
    fun myCard(): ByteArray = device.myCard(clock.now().u())

    /** Adds a contact scanned in person (or received otherwise). */
    fun addContact(handle: String, qr: ByteArray, inPerson: Boolean) = device.addContact(handle, qr, inPerson)

    fun contacts() = device.contacts()

    fun suggestUrgency(): Boolean = UrgencyMode.shouldSuggest(alerts.alerts.value, clock.now())

    /** Registers the issuer certificates of the verified country pack. */
    fun addIssuerCertificate(cert: ByteArray) = verifier.addCertificate(cert)

    override fun close() {
        device.close()
        verifier.close()
    }

    companion object {
        /** Opens (or creates) the installation in [dir]. */
        fun open(dir: String, vault: NativeVault, roots: List<String>, radio: RadioLink, clock: Clock = Clock.SYSTEM) =
            SentinelApp(SentinelDevice.open(dir, vault), AlertVerifier(roots), radio, clock)

        /** In-memory installation (previews, tests). */
        fun ephemeral(roots: List<String>, radio: RadioLink, clock: Clock = Clock.SYSTEM) =
            SentinelApp(SentinelDevice.ephemeral(), AlertVerifier(roots), radio, clock)
    }
}
