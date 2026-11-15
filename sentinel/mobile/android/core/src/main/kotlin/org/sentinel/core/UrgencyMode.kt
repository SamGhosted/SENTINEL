package org.sentinel.core

/**
 * Urgency mode (§7.1): a stripped-down, high-contrast screen with only the
 * vital actions. Suggested — never forced — when a verified, official,
 * severe alert is active; always available manually.
 */
object UrgencyMode {
    /** The vital actions, in display order. */
    val actions = listOf("call-emergency", "sos", "alerts", "meeting-point", "family")

    /**
     * Whether to suggest switching to urgency mode: an official (not an
     * exercise), severe, unexpired alert whose area covers the user.
     */
    fun shouldSuggest(alerts: List<ShownAlert>, now: Long): Boolean =
        alerts.any { !it.exercise && it.severe && it.concernsUser && it.expires > now }
}
