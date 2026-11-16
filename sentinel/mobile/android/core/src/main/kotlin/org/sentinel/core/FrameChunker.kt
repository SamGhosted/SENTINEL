package org.sentinel.core

/**
 * Splits mesh frames into link-layer chunks (BLE MTU) and reassembles them.
 * Chunk layout: `[frame id: 2][index: 1][count: 1][data]`. Pure logic, no
 * cryptography: frames are already encrypted/signed by the core, and any
 * corruption is rejected by the core's verification.
 */
object FrameChunker {
    const val HEADER = 4
    const val MAX_CHUNKS = 255

    /** Splits [frame] for a link whose payload capacity is [capacity] bytes. */
    fun split(frameId: Int, frame: ByteArray, capacity: Int): List<ByteArray> {
        val size = (capacity - HEADER).coerceAtLeast(16)
        val count = maxOf(1, (frame.size + size - 1) / size)
        require(count <= MAX_CHUNKS) { "frame too large for this link" }
        return (0 until count).map { i ->
            byteArrayOf((frameId shr 8).toByte(), frameId.toByte(), i.toByte(), count.toByte()) +
                frame.copyOfRange(i * size, minOf(frame.size, (i + 1) * size))
        }
    }
}

/**
 * Reassembles chunks per (link, frame id); stale partial frames expire.
 *
 * Fairness: each link may hold at most [maxPerLink] partial frames, and when
 * one starts more it evicts its own oldest, so a neighbour flooding new frame
 * ids cannot push out the frames of the other neighbours.
 */
class Reassembler(
    private val ttlMillis: Long = 30_000,
    private val maxPending: Int = 64,
    private val maxPerLink: Int = 8,
) {
    private class Partial(val chunks: Array<ByteArray?>, val started: Long)
    private val partials = LinkedHashMap<Pair<Long, Int>, Partial>()

    /** Adds a chunk; returns the whole frame once complete. */
    @Synchronized
    fun add(link: Long, chunk: ByteArray, nowMillis: Long): ByteArray? {
        if (chunk.size <= FrameChunker.HEADER) return null
        val fid = ((chunk[0].toInt() and 0xff) shl 8) or (chunk[1].toInt() and 0xff)
        val index = chunk[2].toInt() and 0xff
        val count = chunk[3].toInt() and 0xff
        if (count == 0 || index >= count) return null
        partials.entries.removeAll { nowMillis - it.value.started > ttlMillis }
        val key = link to fid
        val p = partials[key] ?: Partial(arrayOfNulls(count), nowMillis).also {
            val own = partials.keys.filter { k -> k.first == link }
            when {
                own.size >= maxPerLink -> partials.remove(own.first())
                partials.size >= maxPending -> partials.remove(partials.keys.first())
            }
            partials[key] = it
        }
        if (p.chunks.size != count) {
            partials.remove(key)
            return null
        }
        p.chunks[index] = chunk.copyOfRange(FrameChunker.HEADER, chunk.size)
        if (p.chunks.any { it == null }) return null
        partials.remove(key)
        val out = java.io.ByteArrayOutputStream()
        p.chunks.forEach { out.write(it!!) }
        return out.toByteArray()
    }

    /** Forgets a link's partial frames (link down). */
    @Synchronized
    fun forget(link: Long) {
        partials.keys.removeAll { it.first == link }
    }
}

/** A [RadioLink] whose target is set once the radio exists. */
class ForwardingRadio : RadioLink {
    @Volatile var target: RadioLink? = null
    override fun send(peer: Long, frame: ByteArray) {
        target?.send(peer, frame)
    }
}
