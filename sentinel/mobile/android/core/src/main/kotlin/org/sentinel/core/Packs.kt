package org.sentinel.core

import java.io.ByteArrayOutputStream
import java.net.HttpURLConnection
import java.net.URI
import org.sentinel.core.ffi.ChunkFetcher
import org.sentinel.core.ffi.EmergencyContact
import org.sentinel.core.ffi.InstalledPack

/**
 * Fetches bytes for the pack downloader. Untrusted: the Rust core verifies
 * every manifest and chunk. Returns null on any failure.
 */
fun interface Transport {
    fun get(url: String, maxBytes: Int): ByteArray?
}

/**
 * HTTPS only, nothing that identifies the phone: no cookie, no account, a
 * fixed user agent, no redirect followed, bounded size. The only network
 * code of the app.
 */
class HttpsTransport : Transport {
    override fun get(url: String, maxBytes: Int): ByteArray? = runCatching {
        val u = URI(url).toURL()
        if (u.protocol != "https") return null
        val c = u.openConnection() as HttpURLConnection
        try {
            c.connectTimeout = 15_000
            c.readTimeout = 30_000
            c.useCaches = false
            c.instanceFollowRedirects = false
            c.setRequestProperty("User-Agent", "SENTINEL")
            c.setRequestProperty("Accept", "application/octet-stream")
            if (c.responseCode != 200) return null
            c.inputStream.use { input ->
                val out = ByteArrayOutputStream()
                val buf = ByteArray(16 * 1024)
                while (true) {
                    val n = input.read(buf)
                    if (n < 0) break
                    if (out.size() + n > maxBytes) return null
                    out.write(buf, 0, n)
                }
                out.toByteArray()
            }
        } finally {
            c.disconnect()
        }
    }.getOrNull()
}

/** The SENTINEL server's pack routes (`GET /v1/packs/{CC}`, `GET /v1/chunks/{sha256}`). */
class PackServer(baseUrl: String, private val transport: Transport = HttpsTransport()) {
    private val base = baseUrl.trimEnd('/')

    fun manifest(country: String): ByteArray? =
        if (COUNTRY.matches(country)) transport.get("$base/v1/packs/$country", MAX_MANIFEST) else null

    fun chunk(hash: String): ByteArray? =
        if (HASH.matches(hash)) transport.get("$base/v1/chunks/$hash", CHUNK) else null

    internal val fetcher = object : ChunkFetcher {
        override fun fetch(hash: String): ByteArray? = chunk(hash)
    }

    companion object {
        private val COUNTRY = Regex("^[A-Z]{2}$")
        private val HASH = Regex("^[0-9a-f]{64}$")
        const val MAX_MANIFEST = 4 * 1024 * 1024
        const val CHUNK = 64 * 1024
    }
}

/** What the verified packs give the app. */
data class PackContents(
    val installed: List<InstalledPack> = emptyList(),
    /** Emergency numbers of the packs (empty: the app's built-in fallback). */
    val emergency: List<EmergencyContact> = emptyList(),
    /** Assistant, ACADEMY and FITNESS documents (the JSON files under `docs/`). */
    val documents: List<ByteArray> = emptyList(),
)

/** Result of a pack operation, for the UI. */
sealed interface PackResult {
    data class Installed(val pack: InstalledPack) : PackResult
    /** The offered version is not newer than the installed one. */
    data object UpToDate : PackResult
    /** Server unreachable, or no pack for this country. */
    data object Unreachable : PackResult
    /** Verification failed: nothing was installed. */
    data class Refused(val reason: String) : PackResult
}

internal fun refusal(e: Throwable): PackResult {
    val m = e.message ?: ""
    return if (m.contains("rollback")) PackResult.UpToDate else PackResult.Refused(m)
}

/** A point drawn above the offline map. */
data class MapPoint(val lat: Double, val lon: Double, val name: String)

/** GeoJSON FeatureCollection of points (names escaped for JSON). */
fun pointsGeoJson(points: List<MapPoint>): String {
    fun esc(s: String) = buildString {
        for (c in s) when {
            c == '"' -> append("\\\"")
            c == '\\' -> append("\\\\")
            c < ' ' -> append("\\u%04x".format(c.code))
            else -> append(c)
        }
    }
    return points.filter { it.lat.isFinite() && it.lon.isFinite() }.joinToString(
        prefix = """{"type":"FeatureCollection","features":[""", postfix = "]}",
    ) { p ->
        """{"type":"Feature","geometry":{"type":"Point","coordinates":[${p.lon},${p.lat}]},"properties":{"name":"${esc(p.name)}"}}"""
    }
}

/** The offline map of an installed pack, ready for MapLibre. */
data class OfflineMap(val country: String, val info: org.sentinel.core.ffi.MapInfo, val styleJson: String)
