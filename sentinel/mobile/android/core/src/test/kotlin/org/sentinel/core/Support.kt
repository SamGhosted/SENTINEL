package org.sentinel.core

import java.io.File
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec
import org.sentinel.core.ffi.NativeVault

const val NOW = 1_800_000_100L

/** A mutable clock for tests. */
class TestClock(var t: Long = NOW) : Clock {
    override fun now() = t
}

/** Test vault: JCE AES-256-GCM, the purpose bound as associated data. */
class JceVault(private val key: SecretKey = KeyGenerator.getInstance("AES").apply { init(256) }.generateKey()) : NativeVault {
    override fun wrap(purpose: String, key: ByteArray): ByteArray {
        val c = Cipher.getInstance("AES/GCM/NoPadding")
        c.init(Cipher.ENCRYPT_MODE, this.key)
        c.updateAAD(purpose.toByteArray())
        return c.iv + c.doFinal(key)
    }

    override fun unwrap(purpose: String, wrapped: ByteArray): ByteArray {
        val c = Cipher.getInstance("AES/GCM/NoPadding")
        c.init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(128, wrapped.copyOfRange(0, 12)))
        c.updateAAD(purpose.toByteArray())
        return c.doFinal(wrapped, 12, wrapped.size - 12)
    }
}

/** Fixtures generated at test time by `sentinel-keytool` (throwaway keys). */
object Fixtures {
    private val dir = File(System.getProperty("sentinel.fixtures"))
    val root: String get() = File(dir, "root.pub").readText().trim()
    val actual: ByteArray get() = File(dir, "actual.sal").readBytes()
    val exercise: ByteArray get() = File(dir, "exercise.sal").readBytes()
}

/** An in-memory "radio": every node hears the others, frames are queued. */
class Air {
    private val nodes = mutableListOf<SentinelApp>()
    private val queue = ArrayDeque<Triple<Int, Int, ByteArray>>()

    inner class Link(private val me: () -> Int) : RadioLink {
        override fun send(peer: Long, frame: ByteArray) {
            queue.addLast(Triple(me(), peer.toInt(), frame))
        }
    }

    fun join(make: (RadioLink) -> SentinelApp): SentinelApp {
        val index = nodes.size
        val app = make(Link { index })
        nodes += app
        return app
    }

    /** Brings everyone into range, then delivers frames until quiet. */
    fun meetAll() {
        for ((i, a) in nodes.withIndex()) for (j in nodes.indices) if (i != j) a.mesh.onNeighbourUp(j.toLong())
        drain()
    }

    fun drain() {
        var guard = 0
        while (queue.isNotEmpty() && guard++ < 10_000) {
            val (from, to, frame) = queue.removeFirst()
            nodes[to].mesh.onFrame(from.toLong(), frame)
        }
    }
}
