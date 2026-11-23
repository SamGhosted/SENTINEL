package org.sentinel.core

import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertTrue

class MultiRadioTest {
    private class Recorder : RadioEvents {
        val up = mutableListOf<Long>()
        val down = mutableListOf<Long>()
        val frames = mutableListOf<Pair<Long, ByteArray>>()
        override fun onNeighbourUp(peer: Long) { up += peer }
        override fun onNeighbourDown(peer: Long) { down += peer }
        override fun onFrame(from: Long, frame: ByteArray) { frames += from to frame }
    }

    private class Link : RadioLink {
        val sent = mutableListOf<Pair<Long, ByteArray>>()
        override fun send(peer: Long, frame: ByteArray) { sent += peer to frame }
    }

    @Test
    fun framesGoBackThroughTheTransportOfTheNeighbour() {
        val mesh = Recorder()
        val multi = MultiRadio(mesh)
        val ble = Link()
        val wifi = Link()
        multi.eventsFor(ble).onNeighbourUp(11)
        multi.eventsFor(wifi).onNeighbourUp(22)
        multi.send(11, byteArrayOf(1))
        multi.send(22, byteArrayOf(2))
        assertEquals(listOf(11L), ble.sent.map { it.first })
        assertEquals(listOf(22L), wifi.sent.map { it.first })
        multi.eventsFor(wifi).onFrame(22, byteArrayOf(9))
        assertEquals(22L, mesh.frames.single().first)
        assertEquals(1, multi.neighbours(ble))
    }

    @Test
    fun aCollisionBetweenTransportsIsReKeyed() {
        val mesh = Recorder()
        val multi = MultiRadio(mesh)
        val ble = Link()
        val wifi = Link()
        multi.eventsFor(ble).onNeighbourUp(7)
        multi.eventsFor(wifi).onNeighbourUp(7) // same random id on another transport
        assertEquals(2, mesh.up.toSet().size)
        val alias = mesh.up[1]
        multi.send(alias, byteArrayOf(5))
        assertEquals(7L, wifi.sent.single().first)
        assertTrue(ble.sent.isEmpty())
        multi.eventsFor(wifi).onFrame(7, byteArrayOf(3))
        assertEquals(alias, mesh.frames.single().first)
        assertContentEquals(byteArrayOf(3), mesh.frames.single().second)
        multi.eventsFor(wifi).onNeighbourDown(7)
        assertEquals(listOf(alias), mesh.down)
        multi.send(alias, byteArrayOf(6)) // gone: dropped
        assertEquals(1, wifi.sent.size)
    }

    @Test
    fun anUnannouncedLinkIsIgnored() {
        val mesh = Recorder()
        val multi = MultiRadio(mesh)
        multi.eventsFor(Link()).onFrame(99, byteArrayOf(1))
        assertTrue(mesh.frames.isEmpty())
    }
}
