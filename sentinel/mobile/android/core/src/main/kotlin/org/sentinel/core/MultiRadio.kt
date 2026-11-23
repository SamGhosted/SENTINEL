package org.sentinel.core

import java.util.concurrent.ConcurrentHashMap

/**
 * Combines several radio transports (Bluetooth LE, Wi-Fi Aware…) into the
 * one [RadioLink] the [MeshController] sends through. Each transport gets
 * its own [RadioEvents] from [eventsFor]: the combiner remembers which
 * transport a neighbour appeared on, so a frame for it goes back through
 * that transport. Link ids are random per transport and session; a rare
 * collision between two transports is resolved by re-keying the newcomer.
 *
 * The same phone seen on two transports is two neighbours for the core,
 * which already drops duplicate bundles (each bundle has an id).
 */
class MultiRadio(private val mesh: RadioEvents) : RadioLink {
    private val owner = ConcurrentHashMap<Long, RadioLink>()
    // (transport, its own id) <-> combined id, when a collision forced a re-key.
    private val toCombined = ConcurrentHashMap<Pair<RadioLink, Long>, Long>()
    private val toLocal = ConcurrentHashMap<Long, Pair<RadioLink, Long>>()
    private var nextAlias = Long.MIN_VALUE

    /** The events a transport reports to; [link] is that transport. */
    fun eventsFor(link: RadioLink): RadioEvents = object : RadioEvents {
        override fun onNeighbourUp(peer: Long) {
            val id = synchronized(this@MultiRadio) {
                var id = peer
                if (owner[peer] != null && owner[peer] !== link) {
                    id = nextAlias++
                }
                owner[id] = link
                toCombined[link to peer] = id
                toLocal[id] = link to peer
                id
            }
            mesh.onNeighbourUp(id)
        }

        override fun onNeighbourDown(peer: Long) {
            val id = synchronized(this@MultiRadio) {
                val id = toCombined.remove(link to peer) ?: return
                owner.remove(id)
                toLocal.remove(id)
                id
            }
            mesh.onNeighbourDown(id)
        }

        override fun onFrame(from: Long, frame: ByteArray) {
            val id = toCombined[link to from] ?: return // a frame from an unannounced link
            mesh.onFrame(id, frame)
        }
    }

    /**
     * The events of a transport that needs them in its constructor, before it
     * exists: [link] is read on the first event.
     */
    fun eventsLater(link: () -> RadioLink): RadioEvents = object : RadioEvents {
        private val inner by lazy { eventsFor(link()) }
        override fun onNeighbourUp(peer: Long) = inner.onNeighbourUp(peer)
        override fun onNeighbourDown(peer: Long) = inner.onNeighbourDown(peer)
        override fun onFrame(from: Long, frame: ByteArray) = inner.onFrame(from, frame)
    }

    override fun send(peer: Long, frame: ByteArray) {
        val (link, local) = toLocal[peer] ?: return
        link.send(local, frame)
    }

    /** Number of neighbours per transport, for display. */
    fun neighbours(link: RadioLink): Int = owner.values.count { it === link }
}
