package org.sentinel.core

import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import org.sentinel.core.ffi.EmergencyContact
import org.sentinel.core.ffi.AlertVerifier
import org.sentinel.core.ffi.NativeVault
import org.sentinel.core.ffi.PackStore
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
    packDir: String,
    roots: List<String>,
) : AutoCloseable {
    /** Country packs: verified against the embedded roots, counter in the encrypted store. */
    val packs = PackStore(device, packDir, roots)
    private val packState = MutableStateFlow(PackContents())
    val packContents: StateFlow<PackContents> = packState.asStateFlow()

    val alerts = AlertFeed(verifier, clock)
    val conversations = Conversations()
    val mesh = MeshController(device.meshNode(verifier), radio, device, alerts, conversations, clock)

    init {
        // Conversations survive restarts: they come from the encrypted store.
        conversations.load(device.history("", HISTORY_SHOWN)) { device.messageStatus(it) }
        refreshPacks()
    }

    /**
     * Applies the installed packs: alert issuer certificates to the
     * verifier, emergency numbers and documents to the UI. A pack whose
     * core cannot be read is skipped.
     */
    fun refreshPacks() {
        val installed = runCatching { packs.installed() }.getOrDefault(emptyList())
        val emergency = mutableListOf<EmergencyContact>()
        val documents = mutableListOf<ByteArray>()
        for (p in installed) {
            runCatching {
                val core = packs.core(p.country)
                core.issuerCerts.forEach { runCatching { verifier.addCertificate(it) } }
                // Signed by the root, checked by the core; an older list is ignored.
                core.alertRevocation?.let { runCatching { verifier.applyRevocation(it) } }
                emergency += core.emergency
                documents += packs.documents(p.country)
            }
        }
        packState.value = PackContents(installed, emergency.distinctBy { it.number }, documents)
    }

    /** Downloads (or updates) the pack of [country]. Blocking: call off the main thread. */
    fun downloadPack(server: PackServer, country: String): PackResult {
        val signed = server.manifest(country) ?: return PackResult.Unreachable
        val result = runCatching {
            packs.offer(signed, clock.now().u())
            PackResult.Installed(packs.install(country, server.fetcher))
        }.getOrElse { refusal(it) }
        if (result is PackResult.Installed) refreshPacks()
        return result
    }

    /** Installs a pack file received offline (untrusted, verified like a download). */
    fun installPackFile(path: String): PackResult {
        val result = runCatching { PackResult.Installed(packs.installBundle(path, clock.now().u())) }
            .getOrElse { refusal(it) }
        if (result is PackResult.Installed) refreshPacks()
        return result
    }

    /**
     * The offline map of the first installed pack that has one, with the
     * family's meeting points and the approximate position drawn above.
     * Every source is a local file. Null: no map in the installed packs.
     */
    fun offlineMap(meetingPoints: List<MapPoint>, highContrast: Boolean = false): OfflineMap? {
        val overlays = buildList {
            if (meetingPoints.isNotEmpty()) add(org.sentinel.core.ffi.MapOverlay("meeting", "#0b4f8a", pointsGeoJson(meetingPoints)))
            position.value?.let { add(org.sentinel.core.ffi.MapOverlay("me", "#d1242f", pointsGeoJson(listOf(MapPoint(it.lat, it.lon, ""))))) }
        }
        for (p in packContents.value.installed) {
            val info = runCatching { packs.mapInfo(p.country) }.getOrNull() ?: continue
            val style = runCatching { packs.mapStyle(p.country, overlays, highContrast) }.getOrNull() ?: continue
            return OfflineMap(p.country, info, style)
        }
        return null
    }

    /** Writes the installed pack of [country] as one file, to share offline. */
    fun exportPackFile(country: String, path: String) = packs.exportBundle(country, path)

    /** The on-device model offered by the installed packs (AI level 2), managed under [dir]. */
    fun modelManager(dir: java.io.File, baseUrl: String?): ModelManager = ModelManager(dir, {
        packContents.value.installed.firstNotNullOfOrNull { p -> runCatching { packs.modelInfo(p.country) }.getOrNull() }
    }, baseUrl?.takeIf { it.startsWith("https://") })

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
        packs.close()
        device.close()
        verifier.close()
    }

    companion object {
        /** Opens (or creates) the installation in [dir]. */
        fun open(dir: String, vault: NativeVault, roots: List<String>, radio: RadioLink, clock: Clock = Clock.SYSTEM) =
            SentinelApp(SentinelDevice.open(dir, vault), AlertVerifier(roots), radio, clock, "$dir/packs", roots)

        /** In-memory installation (previews, tests). */
        fun ephemeral(roots: List<String>, radio: RadioLink, clock: Clock = Clock.SYSTEM) =
            SentinelApp(
                SentinelDevice.ephemeral(), AlertVerifier(roots), radio, clock,
                java.nio.file.Files.createTempDirectory("sentinel-packs").toString(), roots,
            )
    }
}
