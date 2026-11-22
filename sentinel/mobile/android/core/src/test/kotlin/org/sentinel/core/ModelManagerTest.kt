package org.sentinel.core

import java.io.File
import java.nio.file.Files
import java.security.MessageDigest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertTrue
import org.sentinel.core.ffi.DeviceCapabilities
import org.sentinel.core.ffi.PackModel

class ModelManagerTest {
    private val weights = "model weights".toByteArray()
    private val sha = MessageDigest.getInstance("SHA-256").digest(weights).joinToString("") { "%02x".format(it) }
    private val model = PackModel("Test 1B", "mediapipe-task", 1u, 2048u, sha, "test")
    private val good = DeviceCapabilities(8192u, 10_000u, 8u, 90u, true, true)

    private class Fake(val body: ByteArray) : FileTransport {
        var urls = mutableListOf<String>()
        override fun download(url: String, dest: File, maxBytes: Long): Boolean {
            urls += url
            dest.writeBytes(body)
            return true
        }
    }

    @Test
    fun downloadedThenVerifiedThenReady() {
        val dir = Files.createTempDirectory("models").toFile()
        val t = Fake(weights)
        val m = ModelManager(dir, { model }, "https://sentinel.example", t)
        assertIs<ModelManager.State.Later>(m.state(good.copy(unmetered = false)))
        assertIs<ModelManager.State.NotCapable>(m.state(good.copy(ramMb = 1024u)))
        val s = m.fetch(good)
        assertIs<ModelManager.State.Ready>(s)
        assertEquals(listOf("https://sentinel.example/v1/models/$sha"), t.urls)
        assertTrue(File(s.path).exists())
        // Ready without a new download, even off Wi-Fi.
        assertIs<ModelManager.State.Ready>(m.state(good.copy(unmetered = false)))
        m.remove()
        assertIs<ModelManager.State.Available>(m.state(good))
    }

    @Test
    fun aFileThatDoesNotMatchTheSignedPackIsDeleted() {
        val dir = Files.createTempDirectory("models").toFile()
        val m = ModelManager(dir, { model }, "https://sentinel.example", Fake("tampered weights".toByteArray()))
        assertIs<ModelManager.State.Available>(m.fetch(good))
        assertFalse(dir.listFiles()!!.any { it.name.startsWith(sha) })
    }

    @Test
    fun noModelOffered() {
        val m = ModelManager(Files.createTempDirectory("m").toFile(), { null }, "https://x", Fake(weights))
        assertIs<ModelManager.State.None>(m.state(good))
    }
}
