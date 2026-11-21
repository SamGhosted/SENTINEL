package org.sentinel.core

import java.io.File
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertIs
import kotlin.test.assertNull
import kotlin.test.assertTrue

/** Country packs: download, offline file, contents in use. */
class PacksTest {
    private val dir = File(System.getProperty("sentinel.fixtures"), "pack")
    private val radio = object : RadioLink { override fun send(peer: Long, frame: ByteArray) {} }

    /** Serves the fixture pack as the SENTINEL server does; can corrupt chunks. */
    private class FakeServer(val dir: File, val corrupt: Boolean = false) : Transport {
        val urls = mutableListOf<String>()
        override fun get(url: String, maxBytes: Int): ByteArray? {
            urls += url
            val b = when {
                url == "https://packs.test/v1/packs/FR" -> File(dir, "manifest.spk").readBytes()
                url.startsWith("https://packs.test/v1/chunks/") ->
                    File(dir, "chunks/" + url.substringAfterLast('/')).takeIf { it.exists() }?.readBytes()
                else -> null
            } ?: return null
            if (corrupt && url.contains("/chunks/")) b[0] = (b[0].toInt() xor 1).toByte()
            return if (b.size <= maxBytes) b else null
        }
    }

    private fun app() = SentinelApp.ephemeral(listOf(Fixtures.root), radio, TestClock())

    @Test
    fun downloadVerifiesInstallsAndFeedsTheApp() {
        val a = app()
        assertTrue(a.packContents.value.installed.isEmpty())
        // A corrupted chunk: refused, nothing installed.
        val bad = a.downloadPack(PackServer("https://packs.test", FakeServer(dir, corrupt = true)), "FR")
        assertIs<PackResult.Refused>(bad)
        assertTrue(a.packContents.value.installed.isEmpty())
        val server = FakeServer(dir)
        val ok = a.downloadPack(PackServer("https://packs.test", server), "FR")
        assertIs<PackResult.Installed>(ok)
        assertEquals("FR", ok.pack.country)
        // Only the two pack routes, nothing identifying the phone.
        assertTrue(server.urls.all { it.startsWith("https://packs.test/v1/packs/") || it.startsWith("https://packs.test/v1/chunks/") })
        val c = a.packContents.value
        assertEquals(listOf("112", "15"), c.emergency.map { it.number })
        assertEquals(2, c.documents.size)
        // Same version again: up to date. Unknown country: unreachable.
        assertEquals(PackResult.UpToDate, a.downloadPack(PackServer("https://packs.test", server), "FR"))
        assertEquals(PackResult.Unreachable, a.downloadPack(PackServer("https://packs.test", server), "BE"))
        // The learning path of the pack, with progress.
        val p = a.packs.learningPaths("FR", NOW.toULong()).single()
        assertEquals("test-alerter", p.next)
    }

    @Test
    fun packFileSharedOfflineAndTamperedFileRefused() {
        val a = app()
        assertIs<PackResult.Installed>(a.installPackFile(File(dir, "FR.spkb").path))
        val shared = File.createTempFile("pack-FR", ".spkb")
        a.exportPackFile("FR", shared.path)
        val b = app()
        val bytes = shared.readBytes()
        bytes[bytes.size - 5] = (bytes[bytes.size - 5].toInt() xor 1).toByte()
        val tampered = File.createTempFile("bad", ".spkb").apply { writeBytes(bytes) }
        assertIs<PackResult.Refused>(b.installPackFile(tampered.path))
        assertTrue(b.packContents.value.installed.isEmpty())
        assertIs<PackResult.Installed>(b.installPackFile(shared.path))
        assertEquals(1, b.packContents.value.installed.size)
        assertEquals(PackResult.UpToDate, b.installPackFile(shared.path))
    }

    @Test
    fun theRealTransportRefusesAnythingButHttps() {
        assertNull(HttpsTransport().get("http://packs.test/v1/packs/FR", 10))
        assertNull(PackServer("https://packs.test", FakeServer(dir)).chunk("../../etc/passwd"))
        assertNull(PackServer("https://packs.test", FakeServer(dir)).manifest("fr/../x"))
    }

    @Test
    fun offlineMapStyleIsLocalWithMeetingPointsAndLabels() {
        val a = app()
        assertNull(a.offlineMap(emptyList()), "no pack, no map")
        assertIs<PackResult.Installed>(a.installPackFile(File(dir, "FR.spkb").path))
        a.setPosition(48.85, 2.35)
        val m = a.offlineMap(listOf(MapPoint(48.86, 2.34, "Gymnase \"Nord\"")))!!
        assertEquals("FR", m.country)
        assertEquals(14, m.info.maxZoom.toInt())
        assertTrue(m.styleJson.contains("\"pmtiles://file://"))
        assertTrue(m.styleJson.contains("glyphs/{fontstack}/{range}.pbf") && m.styleJson.contains("file://"))
        assertTrue(m.styleJson.contains("\"meeting\"") && m.styleJson.contains("\"me\"") && m.styleJson.contains("\"shelters\""))
        assertTrue(m.styleJson.contains("Gymnase \\\"Nord\\\""), "name escaped")
        assertTrue(!m.styleJson.contains("http://") && !m.styleJson.contains("https://"))
        val hc = a.offlineMap(emptyList(), highContrast = true)!!
        assertTrue(hc.styleJson.contains("#000000"))
    }
}
