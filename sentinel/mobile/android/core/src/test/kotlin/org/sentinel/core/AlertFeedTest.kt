package org.sentinel.core

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue
import org.sentinel.core.ffi.AlertVerifier

class AlertFeedTest {
    private val clock = TestClock()

    @Test
    fun officialAlertIsShownExerciseIsLabelled() {
        val feed = AlertFeed(AlertVerifier(listOf(Fixtures.root)), clock)
        assertEquals("official", feed.ingest(Fixtures.actual).kind)
        assertEquals("exercise", feed.ingest(Fixtures.exercise).kind)
        val shown = feed.alerts.value
        assertEquals(2, shown.size)
        assertFalse(shown[0].exercise, "official alerts come first")
        assertTrue(shown[1].exercise)
        assertTrue(UrgencyMode.shouldSuggest(shown, clock.now()))
    }

    @Test
    fun urgencyIsSuggestedOnlyInsideTheAlertArea() {
        val feed = AlertFeed(AlertVerifier(listOf(Fixtures.root)), clock)
        feed.setPosition(43.30, 5.37) // Marseille: outside the Paris area.
        feed.ingest(Fixtures.actual)
        assertFalse(feed.alerts.value.single().concernsUser)
        assertFalse(UrgencyMode.shouldSuggest(feed.alerts.value, clock.now()))
        feed.setPosition(48.86, 2.34) // Paris.
        feed.ingest(Fixtures.actual)
        assertTrue(UrgencyMode.shouldSuggest(feed.alerts.value, clock.now()))
    }

    @Test
    fun tamperedUnknownRootAndExpiredAreNeverShown() {
        val feed = AlertFeed(AlertVerifier(listOf(Fixtures.root)), clock)
        val bad = Fixtures.actual.copyOf().also { it[it.size - 80] = (it[it.size - 80].toInt() xor 1).toByte() }
        assertEquals("rejected", feed.ingest(bad).kind)
        assertEquals("rejected", feed.ingest("junk".toByteArray()).kind)
        // A verifier that does not trust this root refuses the genuine alert.
        val other = AlertFeed(AlertVerifier(emptyList()), clock)
        assertEquals("rejected", other.ingest(Fixtures.actual).kind)
        assertTrue(feed.alerts.value.isEmpty() && other.alerts.value.isEmpty())
        assertEquals(2, feed.rejected)

        feed.ingest(Fixtures.actual)
        clock.t += 7 * 3600
        feed.expire()
        assertTrue(feed.alerts.value.isEmpty(), "expired alerts disappear")
        assertEquals("rejected", feed.ingest(Fixtures.actual).kind)
        assertFalse(UrgencyMode.shouldSuggest(feed.alerts.value, clock.now()))
    }
}
