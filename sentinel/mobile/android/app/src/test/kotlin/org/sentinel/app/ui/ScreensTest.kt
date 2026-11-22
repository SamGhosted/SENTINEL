package org.sentinel.app.ui

import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.hasClickAction
import androidx.compose.ui.test.hasScrollAction
import androidx.compose.ui.test.hasSetTextAction
import androidx.compose.ui.test.hasText
import androidx.compose.ui.test.performTextInput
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
        a.device.loadPlan().also { it.addMeetingPoint("École", 48.85, 2.35); a.device.savePlan(it) }
        for (tab in listOf("Alertes", "Carte", "Messages", "Plan familial", "Plus")) {
            compose.onNodeWithText(tab).performClick()
            compose.waitForIdle()
            val small = compose.onAllNodes(hasClickAction()).fetchSemanticsNodes()
                // The target's own size, not the part visible on screen (a field
                // cut by the bottom edge of a scrolling list is not small).
                .filter { it.size.height / density < 47.5f }
            assertTrue("$tab: ${small.size} target(s) under 48dp: ${small.map { it.config }}", small.isEmpty())
        }
    }

    @Test
    fun moreMenuOpensHelpLearningAndProfile() {
        val a = app()
        compose.setContent { SentinelTheme { SentinelScreens(a, noRoot = false) } }
        compose.onNodeWithText("Plus").performClick()
        compose.onNodeWithText("Apprendre").performClick()
        compose.onNodeWithText("Aucun parcours pour l'instant", substring = true).assertIsDisplayed()
        compose.onNodeWithText("Retour").performClick()
        compose.onNodeWithText("Profil et réglages").performClick()
        compose.onNodeWithText("Empreinte de ce téléphone").assertIsDisplayed()
        compose.onNodeWithText("Montrer ma carte (code QR)").assertIsDisplayed()
        compose.onNodeWithText("Aucun paquet installé.").performScrollTo().assertIsDisplayed()
        compose.onNodeWithText("Retour").performClick()
        compose.onNodeWithText("Aide").performClick()
        compose.onNodeWithText("Retour").assertIsDisplayed()
    }

    @Test
    fun planRemindersAreShownAndClearedOffline() {
        val a = app()
        compose.setContent { SentinelTheme { SentinelScreens(a, noRoot = false) } }
        compose.onNodeWithText("Plan familial").performClick()
        compose.onNodeWithText("Ajoutez un point de rendez-vous familial", substring = true).assertIsDisplayed()
        compose.onNodeWithText("Relisez le plan en famille", substring = true).assertIsDisplayed()
        compose.onNodeWithText("Plan relu").performClick()
        compose.waitForIdle()
        assertTrue("review reminder cleared", compose.onAllNodesWithText("Relisez le plan en famille", substring = true).fetchSemanticsNodes().isEmpty())
        compose.onNodeWithText("Exercice fait").performClick()
        compose.waitForIdle()
        assertTrue(compose.onAllNodesWithText("Faites un exercice familial", substring = true).fetchSemanticsNodes().isEmpty())
    }

    @Test
    fun familyScenarioIsSavedAndFlaggedWhenItsPointIsRemoved() {
        val a = app()
        val mp = a.device.loadPlan().let { p -> p.addMeetingPoint("Gymnase", 48.85, 2.35).also { a.device.savePlan(p) } }
        compose.setContent { SentinelTheme { SentinelScreens(a, noRoot = false) } }
        compose.onNodeWithText("Plan familial").performClick()
        val list = compose.onNode(hasScrollAction())
        list.performScrollToNode(hasText("Situation : Inondation"))
        compose.onNodeWithText("Situation : Inondation").performClick()
        compose.onNodeWithText("Situation : Séisme").assertIsDisplayed()
        compose.onNodeWithText("Point de rendez-vous : aucun").performClick()
        list.performScrollToNode(hasText("Enregistrer le scénario"))
        compose.onNodeWithText("Enregistrer le scénario").performClick()
        compose.waitForIdle()
        assertEquals(listOf("earthquake"), a.device.loadPlan().scenarios().map { it.hazard })
        assertEquals(mp, a.device.loadPlan().scenarios()[0].meetingPoint)
        list.performScrollToNode(hasText("Séisme — Gymnase", substring = true))
        // Another member removes the point: the plan says so, offline.
        a.device.loadPlan().also { it.remove("meeting_points", mp); a.device.savePlan(it) }
        val r = a.device.loadPlan().reminders(0u)
        assertTrue(r.any { it.kind == "fix_scenario" && it.item == "earthquake" })
    }

    @Test
    fun meetingPointsAndPlanContactsAreAddedFromThePlanTab() {
        val a = app()
        compose.setContent { SentinelTheme { SentinelScreens(a, noRoot = false) } }
        compose.onNodeWithText("Plan familial").performClick()
        val list = compose.onNode(hasScrollAction())
        // Without a position, a point cannot be placed, and the screen says why.
        list.performScrollToNode(hasText("Position inconnue", substring = true))
        compose.onNodeWithText("Position inconnue", substring = true).assertIsDisplayed()
        a.setPosition(48.85, 2.35)
        list.performScrollToNode(hasText("Nom du point", substring = true))
        compose.onNode(hasSetTextAction() and hasText("Nom du point", substring = true)).performTextInput("Gymnase")
        compose.onNodeWithText("Ajouter à ma position actuelle").performClick()
        compose.waitForIdle()
        val p = a.device.loadPlan().meetingPoints()
        assertEquals(listOf("Gymnase"), p.map { it.name })
        assertEquals(48.85, p[0].lat, 1e-9)
        list.performScrollToNode(hasText("Téléphone"))
        compose.onNode(hasSetTextAction() and hasText("Nom du contact")).performTextInput("Tante")
        compose.onNode(hasSetTextAction() and hasText("Téléphone")).performTextInput("+33 1 23 45 67 89")
        compose.onNodeWithText("Ajouter le contact").performClick()
        compose.waitForIdle()
        assertEquals(listOf("Tante"), a.device.loadPlan().contacts().map { it.name })
        // Both reminders are gone.
        val kinds = a.device.loadPlan().reminders(1_800_000_100uL).map { it.kind }
        assertTrue(kinds.toString(), "add_meeting_point" !in kinds && "add_contact" !in kinds)
    }

    @Test
    fun packReceivedAsFileFeedsTheHelpTab() {
        val a = app()
        compose.setContent { SentinelTheme { SentinelScreens(a, noRoot = false) } }
        compose.onNodeWithText("Aide").performClick()
        compose.onNodeWithText("Aucun paquet pays installé", substring = true).assertIsDisplayed()
        // Download is not configured in test builds: the screen says so.
        compose.onNodeWithText("Téléchargement non configuré", substring = true).assertIsDisplayed()
        // A pack file received offline (what "Ouvrir un fichier reçu" installs).
        assertTrue(a.installPackFile(File(fixtures, "pack/FR.spkb").path) is org.sentinel.core.PackResult.Installed)
        compose.waitForIdle()
        compose.onNodeWithText("FR — version 1", substring = true).assertIsDisplayed()
        compose.onNodeWithText("Partager le paquet").assertIsDisplayed()
        // The assistant now quotes the pack's documents, with their source.
        compose.onNode(hasSetTextAction()).performTextInput("alerter")
        compose.onNodeWithText("Chercher").performClick()
        compose.waitForIdle()
        val list = compose.onNode(hasScrollAction())
        list.performScrollToNode(hasText("[TEST] données de test", substring = true))
        // And the pack's learning path is listed.
        list.performScrollToNode(hasText("[TEST] Parcours"))
        compose.onNodeWithText("[TEST] Niveau 1 — en cours", substring = true).assertIsDisplayed()
        // Read the next content, mark it done; then the second; the level is acquired.
        for (title in listOf("[TEST] Alerter", "[TEST] Position d'attente")) {
            compose.onNode(hasScrollAction()).performScrollToNode(hasText("Ouvrir : $title"))
            compose.onNodeWithText("Ouvrir : $title").performClick()
            compose.onNodeWithText("Source : [TEST] données de test", substring = true).assertIsDisplayed()
            compose.onNode(hasScrollAction()).performScrollToNode(hasText("J'ai terminé"))
            compose.onNodeWithText("J'ai terminé").performClick()
            compose.waitForIdle()
        }
        compose.onNode(hasScrollAction()).performScrollToNode(hasText("[TEST] Niveau 1 — acquis", substring = true))
    }

    @Test
    fun communityReportsAreSentAndShownUnverified() {
        val a = app()
        compose.setContent { SentinelTheme { SentinelScreens(a, noRoot = false) } }
        compose.onNodeWithText("Carte").performClick()
        compose.onNode(hasScrollAction()).performScrollToNode(hasText("Position inconnue", substring = true))
        a.device.loadPlan().also { it.addMeetingPoint("École", 48.85, 2.35); a.device.savePlan(it) }
        compose.onNodeWithText("Alertes").performClick()
        compose.onNodeWithText("Carte").performClick()
        compose.onNode(hasScrollAction()).performScrollToNode(hasText("Près de : École"))
        compose.onNodeWithText("Inondation").performScrollTo().performClick()
        compose.onNodeWithText("Signaler").performScrollTo().performClick()
        compose.onNode(hasScrollAction()).performScrollToNode(hasText("Signalement envoyé (non vérifié)"))
        compose.onNodeWithText("Non vérifié · signalé par 1 personne(s)").performScrollTo().assertIsDisplayed()
        assertEquals("flooding", a.mesh.communityReports.value.single().category)
    }

    @Test
    fun anApproximatePositionLocatesAReport() {
        val a = app()
        a.setPosition(48.8566, 2.3522)
        a.setPosition(Double.NaN, 500.0) // ignored
        assertEquals(48.8566, a.position.value!!.lat, 0.0)
        compose.setContent { SentinelTheme { SentinelScreens(a, noRoot = false) } }
        compose.onNodeWithText("Carte").performClick()
        compose.onNode(hasScrollAction()).performScrollToNode(hasText("Près de : ma position (environ)"))
        compose.onNodeWithText("Signaler").performScrollTo().performClick()
        assertEquals("need_help", a.mesh.communityReports.value.single().category)
    }
}
