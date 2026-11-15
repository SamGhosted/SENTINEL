package org.sentinel.core

/**
 * The native radio layer (Bluetooth LE, Wi-Fi Direct, Multipeer, LoRa
 * bridge). It only moves fixed-size frames; it never sees content in clear.
 */
interface RadioLink {
    /** Sends a frame to a neighbour (link-layer id). */
    fun send(peer: Long, frame: ByteArray)
}

/** Events the radio layer reports to the [MeshController]. */
interface RadioEvents {
    fun onNeighbourUp(peer: Long)
    fun onNeighbourDown(peer: Long)
    fun onFrame(from: Long, frame: ByteArray)
}
