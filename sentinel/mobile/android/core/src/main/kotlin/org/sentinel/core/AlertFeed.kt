package org.sentinel.core

import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import org.sentinel.core.ffi.AlertVerdict
import org.sentinel.core.ffi.AlertVerifier

/** An alert shown to the user. Only built from a locally verified envelope. */
data class ShownAlert(
    val identifier: String,
    val country: String,
    val issuer: String,
    val headline: String,
    val instruction: String,
    val severity: String,
    val expires: Long,
    /** `true` for an exercise: always labelled as such, never as official. */
    val exercise: Boolean,
    val receivedAt: Long,
    /** The alert area covers the user (or the position is unknown). */
    val concernsUser: Boolean = true,
) {
    val severe: Boolean get() = severity == "Extreme" || severity == "Severe"
}

/**
 * Alerts verified **locally** by the Rust core (offline). A rejected
 * envelope (unsigned, badly signed, expired, out of zone, revoked) is never
 * shown nor relayed: "zero false alert".
 */
class AlertFeed(private val verifier: AlertVerifier, private val clock: Clock) {
    private val state = MutableStateFlow<List<ShownAlert>>(emptyList())
    val alerts: StateFlow<List<ShownAlert>> = state.asStateFlow()

    @Volatile private var position: Triple<Double, Double, List<String>>? = null

    /**
     * Last known position and administrative codes (e.g. "FR-75"), kept on
     * the device only. Used to tell whether an alert concerns the user.
     */
    fun setPosition(lat: Double, lon: Double, geocodes: List<String> = emptyList()) {
        position = Triple(lat, lon, geocodes)
    }

    /** Number of envelopes refused (diagnostics only, no content kept). */
    var rejected: Int = 0
        private set

    /**
     * Verifies an envelope (from the mesh, the server or a cell broadcast
     * bridge). Returns the verdict; the alert is shown only if accepted.
     */
    fun ingest(envelope: ByteArray): AlertVerdict {
        val now = clock.now()
        val p = position
        val v = if (p == null) verifier.verify(envelope, now.u())
        else verifier.verifyFor(envelope, now.u(), p.first, p.second, p.third)
        if (v.kind != "official" && v.kind != "exercise") {
            rejected++
            return v
        }
        val alert = ShownAlert(
            identifier = v.identifier,
            country = v.country,
            issuer = v.issuerId,
            headline = v.headline,
            instruction = v.instruction,
            severity = v.severity,
            expires = v.expires.toLong(),
            exercise = v.kind == "exercise",
            receivedAt = now,
            concernsUser = v.concernsUser,
        )
        state.value = (state.value.filterNot { it.identifier == alert.identifier } + alert)
            .filter { it.expires > now }
            .sortedWith(compareBy<ShownAlert> { it.exercise }.thenBy { !it.severe }.thenByDescending { it.receivedAt })
        return v
    }

    /** Drops expired alerts (called by the periodic timer). */
    fun expire() {
        val now = clock.now()
        state.value = state.value.filter { it.expires > now }
    }
}
