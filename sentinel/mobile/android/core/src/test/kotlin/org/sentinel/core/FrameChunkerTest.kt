package org.sentinel.core

import kotlin.random.Random
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNull

class FrameChunkerTest {
    @Test
    fun everyMeshFrameSizeSurvivesAnyChunkOrder() {
        for (size in listOf(512, 2048, 8192, 32768)) {
            val frame = Random(size).nextBytes(size)
            val chunks = FrameChunker.split(7, frame, capacity = 514).shuffled(Random(1))
            val r = Reassembler()
            val got = chunks.dropLast(1).map { r.add(1, it, 0) }
            assertNull(got.firstOrNull { it != null })
            assertContentEquals(frame, r.add(1, chunks.last(), 0))
        }
    }

    @Test
    fun linksAreSeparatedAndStaleOrBadChunksAreDropped() {
        val f = Random(2).nextBytes(2048)
        val c = FrameChunker.split(1, f, 200)
        val r = Reassembler(ttlMillis = 1000)
        c.dropLast(1).forEach { r.add(1, it, 0) }
        assertNull(r.add(2, c.last(), 0), "another link cannot complete the frame")
        assertNull(r.add(1, c.last(), 5000), "stale partial frames expire")
        assertNull(r.add(1, byteArrayOf(0, 1, 5, 3, 9), 0), "index beyond count")
        assertNull(r.add(1, byteArrayOf(0, 1, 0), 0), "too short")
        assertFailsWith<IllegalArgumentException> { FrameChunker.split(1, ByteArray(40_000), 23) }
        assertEquals(1, FrameChunker.split(1, ByteArray(0), 100).size)
    }

    @Test
    fun aFloodingLinkCannotEvictOtherLinksFrames() {
        val f = Random(3).nextBytes(1024)
        val c = FrameChunker.split(9, f, 200)
        val r = Reassembler()
        c.dropLast(1).forEach { r.add(1, it, 0) }
        // Link 2 starts a thousand frames it never finishes.
        for (fid in 0 until 1000) {
            r.add(2, FrameChunker.split(fid, ByteArray(400), 200).first(), 0)
        }
        assertContentEquals(f, r.add(1, c.last(), 0), "link 1's frame survives the flood")
    }
}
