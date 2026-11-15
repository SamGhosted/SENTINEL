package org.sentinel.app.ui

import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.hasClickAction
import androidx.compose.ui.test.hasScrollAction
import androidx.compose.ui.test.hasText
import androidx.compose.ui.test.performScrollToIndex
import androidx.compose.ui.test.performScrollToNode
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.compose.ui.test.onAllNodesWithText
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollTo
import java.io.File
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import org.sentinel.core.Clock
import org.sentinel.core.RadioLink
import org.sentinel.core.SentinelApp

/**
 * The real Compose screens over the real Rust core (host build), on the
 * JVM with Robolectric: what the user sees and can do, without a phone.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35], application = android.app.Application::class)
class ScreensTest {
    @get:Rule
    val compose = createComposeRule()

    private val fixtures = File(System.getProperty("sentinel.fixtures")!!)
    private val root = File(fixtures, "root.pub").readText().trim()
    private val clock = Clock { 1_800_000_100L }
    private val radio = object : RadioLink { override fun send(peer: Long, frame: ByteArray) {} }

    private fun app(roots: List<String> = listOf(root)) = SentinelApp.ephemeral(roots, radio, clock)

    @Test
    fun lockedStoreIsSaidPlainly() {
        compose.setContent { SentinelTheme { SentinelScreens(null, noRoot = false) } }
        compose.onNodeWithText("stockage verrouillé", substring = true).assertIsDisplayed()
    }

    @Test
    fun withoutRootKeysNothingCanBeOfficial() {
        compose.setContent { SentinelTheme { SentinelScreens(app(emptyList()), noRoot = true) } }
        compose.onNodeWithText("Aucune clé racine installée", substring = true).assertIsDisplayed()
        compose.onNodeWithText("Aucune alerte vérifiée en cours.").assertIsDisplayed()
    }

    @Test
    fun verifiedAlertsAreLabelledFromTheCoreVerdict() {
        val a = app()
        a.alerts.ingest(File(fixtures, "actual.sal").readBytes())
        a.alerts.ingest(File(fixtures, "exercise.sal").readBytes())
        val bad = File(fixtures, "actual.sal").readBytes().also { it[it.size - 80] = (it[it.size - 80].toInt() xor 1).toByte() }
        a.alerts.ingest(bad)
        compose.setContent { SentinelTheme { SentinelScreens(a, noRoot = false) } }
        compose.onNodeWithText("OFFICIELLE · vérifiée sur l'appareil").assertIsDisplayed()
        compose.onNode(hasScrollAction()).performScrollToNode(hasText("EXERCICE · ce n'est pas une alerte réelle"))
        compose.onNodeWithText("EXERCICE · ce n'est pas une alerte réelle").assertIsDisplayed()
        assertEquals("the tampered copy is never shown", 2, a.alerts.alerts.value.size)
        // Severe official alert, position unknown: urgency mode is proposed.
        compose.onNode(hasScrollAction()).performScrollToIndex(0)
        compose.onNodeWithText("Alerte officielle grave dans votre zone", substring = true).assertIsDisplayed()
    }

    @Test
    fun urgencyModeShowsOnlyVitalActionsAndSendsASignedSos() {
        val a = app()
        compose.setContent { SentinelTheme { SentinelScreens(a, noRoot = false) } }
        compose.onNodeWithText("Mode urgence").performClick()
        compose.onNodeWithText("Appeler les secours (112)").assertIsDisplayed()
        compose.onNodeWithText("Envoyer un SOS").performClick()
        compose.onNodeWithText("SOS signé envoyé dans le réseau maillé").assertIsDisplayed()
        assertTrue("tabs hidden in urgency mode", compose.onAllNodesWithText("Messages").fetchSemanticsNodes().isEmpty())
        compose.onNodeWithText("Quitter le mode urgence").performClick()
        compose.onNodeWithText("Messages").assertIsDisplayed()
    }

    @Test
    fun relayModeCanBeLoweredToSaveBattery() {
        val a = app()
        compose.setContent { SentinelTheme { SentinelScreens(a, noRoot = false) } }
        compose.onNode(hasScrollAction()).performScrollToNode(hasText("Coupé"))
        compose.onNodeWithText("Réseau maillé : 0 téléphones à portée").assertIsDisplayed()
        compose.onNodeWithText("Économie").performScrollTo().performClick()
        assertEquals("eco", a.mesh.relayMode.value)
        compose.onNodeWithText("Coupé").performScrollTo().performClick()
        assertEquals("off", a.mesh.relayMode.value)
    }

    @Test
    fun everyTouchTargetIsAtLeast48dp() {
        val a = app()
        compose.setContent { SentinelTheme { SentinelScreens(a, noRoot = false) } }
        val density = compose.density.density
        for (tab in listOf("Alertes", "Messages", "Plan familial", "Aide")) {
            compose.onNodeWithText(tab).performClick()
            compose.waitForIdle()
            val small = compose.onAllNodes(hasClickAction()).fetchSemanticsNodes()
                .filter { it.boundsInRoot.height / density < 47.5f }
            assertTrue("$tab: ${small.size} target(s) under 48dp: ${small.map { it.config }}", small.isEmpty())
        }
    }
}
