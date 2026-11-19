package org.sentinel.app.platform

import android.content.Context
import android.content.Intent
import android.net.Uri
import androidx.core.content.FileProvider
import java.io.File
import org.sentinel.core.SentinelApp

/**
 * Pack files shared offline: received from any app (file manager,
 * Bluetooth, Nearby Share, USB key) and given through the share sheet.
 * A received file is untrusted; the core verifies it like a download.
 */
object PackFiles {
    /** Largest pack accepted (the core's bound, 2 GiB, plus the bundle framing). */
    private const val MAX_BYTES = 2L * 1024 * 1024 * 1024 + 64L * 1024 * 1024

    /** Copies a received file into the app's cache; null if unreadable or too large. */
    fun receive(context: Context, uri: Uri): File? = runCatching {
        val out = File(context.cacheDir, "received.spkb")
        context.contentResolver.openInputStream(uri)?.use { input ->
            out.outputStream().use { o ->
                val buf = ByteArray(64 * 1024)
                var total = 0L
                while (true) {
                    val n = input.read(buf)
                    if (n < 0) break
                    total += n
                    if (total > MAX_BYTES) return null
                    o.write(buf, 0, n)
                }
            }
        } ?: return null
        out
    }.getOrNull()

    /** Writes the installed pack as one file and opens the share sheet. */
    fun share(context: Context, app: SentinelApp, country: String) {
        val dir = File(context.cacheDir, "share").apply { mkdirs() }
        dir.listFiles()?.forEach { it.delete() }
        val file = File(dir, "sentinel-$country.spkb")
        app.exportPackFile(country, file.path)
        val uri = FileProvider.getUriForFile(context, context.packageName + ".packs", file)
        val send = Intent(Intent.ACTION_SEND).apply {
            type = "application/octet-stream"
            putExtra(Intent.EXTRA_STREAM, uri)
            addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
        }
        context.startActivity(Intent.createChooser(send, null).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK))
    }
}
