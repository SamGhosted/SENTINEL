package org.sentinel.core

import java.nio.file.Files
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertTrue
import org.sentinel.core.ffi.FfiException

class MeshTest {
    private val clock = TestClock()

    private fun pair(air: Air): Pair<SentinelApp, SentinelApp> {
        val roots = listOf(Fixtures.root)
        val a = air.join { SentinelApp.ephemeral(roots, it, clock) }
        val b = air.join { SentinelApp.ephemeral(roots, it, clock) }
        a.addContact("bob", b.myCard(), inPerson = true)
        b.addContact("alice", a.myCard(), inPerson = true)
        return a to b
    }

    @Test
    fun textGoesThroughTheMeshAndComesBackDelivered() {
        val air = Air()
        val (alice, bob) = pair(air)
        val id = alice.mesh.sendText(bob.fingerprint, "On se retrouve à l'école")
        air.meetAll()
        val got = bob.conversations.with(alice.fingerprint)
        assertEquals(listOf("On se retrouve à l'école"), got.map { it.body })
        air.drain()
        assertEquals("delivered", alice.device.messageStatus(id))
        assertEquals("delivered", alice.conversations.with(bob.fingerprint).single().status)
    }

    @Test
    fun sosAndAlertsAreRelayedButOnlyIfValid() {
        val air = Air()
        val (alice, bob) = pair(air)
        alice.mesh.sendSos("Coincés au 2e étage", 48.85, 2.35)
        assertTrue(alice.mesh.relayAlert(Fixtures.actual))
        val bad = Fixtures.actual.copyOf().also { it[it.size - 80] = (it[it.size - 80].toInt() xor 1).toByte() }
        assertFalse(alice.mesh.relayAlert(bad), "a rejected alert is never relayed")
        air.meetAll()
        assertEquals("Coincés au 2e étage", bob.mesh.sos.value.single().text)
        assertEquals(1, bob.alerts.alerts.value.size)
        assertFalse(bob.alerts.alerts.value.single().exercise)
    }

    @Test
    fun communityReportsCrossTheMeshUnverifiedAndGrouped() {
        val air = Air()
        val (alice, bob) = pair(air)
        assertTrue(alice.mesh.reportCommunity("flooding", "Rue inondée", 48.8566, 2.3522))
        assertFalse(alice.mesh.reportCommunity("nope", "x", 48.0, 2.0), "unknown category")
        air.meetAll()
        val seen = bob.mesh.communityReports.value
        assertEquals(1, seen.size)
        assertEquals("flooding", seen.single().category)
        assertEquals(1u, seen.single().distinctAuthors)
        bob.mesh.reportCommunity("flooding", "Je confirme", 48.8567, 2.3521)
        assertEquals(2u, bob.mesh.communityReports.value.single().distinctAuthors, "corroborated, still unverified")
    }

    @Test
    fun neighboursAndRelayModeAreTracked() {
        val air = Air()
        val (alice, _) = pair(air)
        air.meetAll()
        assertEquals(1, alice.mesh.neighbours.value)
        alice.mesh.onNeighbourDown(1)
        assertEquals(0, alice.mesh.neighbours.value)
        alice.mesh.setRelayMode("eco")
        assertEquals("eco", alice.mesh.relayMode.value)
        assertFailsWith<FfiException> { alice.mesh.setRelayMode("turbo") }
        assertEquals("eco", alice.mesh.relayMode.value, "an invalid mode changes nothing")
    }

    @Test
    fun newDeviceCatchesUpThroughTheMesh() {
        val air = Air()
        val (alice, bob) = pair(air)
        alice.mesh.sendText(bob.fingerprint, "Avant la tablette")
        air.meetAll()
        val tablet = air.join { SentinelApp.ephemeral(listOf(Fixtures.root), it, clock) }
        tablet.linkToOwner(alice.myCard())
        alice.addOwnDevice(tablet.myCard())
        air.meetAll()
        assertEquals(listOf("Avant la tablette"), tablet.conversations.with(bob.fingerprint).map { it.body })
        assertEquals(listOf("bob", "owner"), tablet.contacts().map { it.handle })
    }

    @Test
    fun stateSurvivesRestartAndNeedsTheVault() {
        val dir = Files.createTempDirectory("sentinel").toString()
        val vault = JceVault()
        val radio = object : RadioLink { override fun send(peer: Long, frame: ByteArray) {} }
        val bobApp = SentinelApp.ephemeral(listOf(Fixtures.root), radio, clock)
        val fp = SentinelApp.open(dir, vault, listOf(Fixtures.root), radio, clock).use { app ->
            app.addContact("bob", bobApp.myCard(), true)
            app.mesh.sendText(bobApp.fingerprint, "gardé chiffré")
            app.fingerprint
        }
        SentinelApp.open(dir, vault, listOf(Fixtures.root), radio, clock).use { app ->
            assertEquals(fp, app.fingerprint)
            assertEquals("bob", app.contacts().single().handle)
            assertEquals("in-person", app.contacts().single().verification)
            assertEquals(listOf("gardé chiffré"), app.conversations.with(bobApp.fingerprint).map { it.body })
        }
        assertFailsWith<FfiException> { SentinelApp.open(dir, JceVault(), listOf(Fixtures.root), radio, clock) }
    }
}
