package org.sentinel.core

import java.io.File
import java.io.FileOutputStream
import java.net.HttpURLConnection
import java.net.URI
import org.sentinel.core.ffi.DeviceCapabilities
import org.sentinel.core.ffi.ModelInfo
import org.sentinel.core.ffi.PackModel
import org.sentinel.core.ffi.aiModelDecision
import org.sentinel.core.ffi.verifyModelFile

/**
 * Streams a large file to disk over HTTPS, resuming a partial download
 * (Range), with the same rules as [HttpsTransport]: HTTPS only, no cookie,
 * fixed user agent, no redirect, bounded size. Untrusted: the core checks
 * the SHA-256 against the signed pack before the file is used.
 */
fun interface FileTransport {
    fun download(url: String, dest: File, maxBytes: Long): Boolean
}

class HttpsFileTransport : FileTransport {
    override fun download(url: String, dest: File, maxBytes: Long): Boolean = runCatching {
        val u = URI(url).toURL()
        if (u.protocol != "https") return false
        val have = if (dest.exists()) dest.length() else 0L
        val c = u.openConnection() as HttpURLConnection
        try {
            c.connectTimeout = 15_000
            c.readTimeout = 60_000
            c.useCaches = false
            c.instanceFollowRedirects = false
            c.setRequestProperty("User-Agent", "SENTINEL")
            if (have > 0) c.setRequestProperty("Range", "bytes=$have-")
            val append = when (c.responseCode) {
                206 -> true
                200 -> false
                else -> return false
            }
            var written = if (append) have else 0L
            c.inputStream.use { input ->
                FileOutputStream(dest, append).use { out ->
                    val buf = ByteArray(256 * 1024)
                    while (true) {
                        val n = input.read(buf)
                        if (n < 0) break
                        written += n
                        if (written > maxBytes) return false
                        out.write(buf, 0, n)
                    }
                }
            }
            true
        } finally {
            c.disconnect()
        }
    }.getOrDefault(false)
}

/**
 * The on-device generative model (AI level 2) offered by the signed country
 * pack: whether this phone may take it (the core decides: capable device,
 * Wi-Fi, charging), its download by content address from the SENTINEL
 * server, and its verification against the SHA-256 of the signed pack.
 * A file that does not match is deleted, never used.
 */
class ModelManager(
    private val dir: File,
    private val offered: () -> PackModel?,
    private val baseUrl: String?,
    private val transport: FileTransport = HttpsFileTransport(),
) {
    sealed interface State {
        /** The pack offers no model: AI level 1 (quotes) only. */
        data object None : State
        /** The phone is not capable: level 1 only. */
        data object NotCapable : State
        /** Allowed later: wait for Wi-Fi and charging. */
        data object Later : State
        /** May be downloaded now (size in MiB). */
        data class Available(val model: PackModel) : State
        /** Downloaded and verified. */
        data class Ready(val model: PackModel, val path: String) : State
    }

    private fun info(m: PackModel) = ModelInfo(m.sizeMb, m.minRamMb, m.sha256)
    private fun file(m: PackModel) = File(dir, m.sha256 + if (m.format == "mediapipe-task") ".task" else ".gguf")
    private fun marker(m: PackModel) = File(dir, m.sha256 + ".verified")

    /** Ready only when the file is there and was verified as it is now. */
    private fun verifiedPath(m: PackModel): String? {
        val f = file(m)
        val mk = marker(m)
        if (!f.exists() || !mk.exists()) return null
        return if (mk.readText() == "${f.length()}:${f.lastModified()}") f.path else null
    }

    fun state(caps: DeviceCapabilities): State {
        val m = offered() ?: return State.None
        verifiedPath(m)?.let { return State.Ready(m, it) }
        return when (runCatching { aiModelDecision(caps, info(m)) }.getOrDefault("not-capable")) {
            "allowed" -> State.Available(m)
            "later" -> State.Later
            else -> State.NotCapable
        }
    }

    /**
     * Downloads (resuming) and verifies the model when the core allows it.
     * Returns the new state; on a digest mismatch the file is deleted.
     */
    fun fetch(caps: DeviceCapabilities): State {
        val s = state(caps)
        if (s !is State.Available) return s
        val m = s.model
        val base = baseUrl?.trimEnd('/') ?: return s
        dir.mkdirs()
        val part = File(dir, m.sha256 + ".part")
        if (!transport.download("$base/v1/models/${m.sha256}", part, m.sizeMb.toLong() * 1024 * 1024 + 1)) return s
        val ok = runCatching { verifyModelFile(part.path, info(m)) }.getOrDefault(false)
        if (!ok) {
            part.delete()
            return s
        }
        val f = file(m)
        if (!part.renameTo(f)) return s
        marker(m).writeText("${f.length()}:${f.lastModified()}")
        return State.Ready(m, f.path)
    }

    /** Removes the model (settings: free the space). */
    fun remove() {
        val m = offered() ?: return
        file(m).delete(); marker(m).delete(); File(dir, m.sha256 + ".part").delete()
    }
}
