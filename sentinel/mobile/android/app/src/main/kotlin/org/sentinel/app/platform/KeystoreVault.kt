package org.sentinel.app.platform

import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec
import org.sentinel.core.ffi.FfiException
import org.sentinel.core.ffi.NativeVault

/**
 * Wraps the database key with a non-exportable AES-256-GCM key of the
 * Android Keystore (StrongBox when the phone has one). The wrapping key
 * never leaves the secure hardware; the purpose string is authenticated as
 * associated data.
 */
class KeystoreVault : NativeVault {
    private val alias = "sentinel-vault-v1"

    private fun key(): SecretKey {
        val ks = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        (ks.getKey(alias, null) as? SecretKey)?.let { return it }
        fun spec(strongBox: Boolean) = KeyGenParameterSpec.Builder(
            alias, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT,
        )
            .setKeySize(256)
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setRandomizedEncryptionRequired(true)
            .apply { if (strongBox && Build.VERSION.SDK_INT >= 28) setIsStrongBoxBacked(true) }
            .build()
        val gen = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore")
        // StrongBox exists from Android 9 (API 28); its exception class does
        // not exist before, so it must not be named on older phones.
        if (Build.VERSION.SDK_INT >= 28) {
            try {
                gen.init(spec(strongBox = true))
                return gen.generateKey()
            } catch (e: java.security.ProviderException) {
                // No StrongBox on this phone: the TEE-backed keystore below.
            }
        }
        gen.init(spec(strongBox = false))
        return gen.generateKey()
    }

    override fun wrap(purpose: String, key: ByteArray): ByteArray = try {
        val c = Cipher.getInstance("AES/GCM/NoPadding")
        c.init(Cipher.ENCRYPT_MODE, key())
        c.updateAAD(purpose.toByteArray())
        byteArrayOf(c.iv.size.toByte()) + c.iv + c.doFinal(key)
    } catch (e: Exception) {
        throw FfiException.Internal()
    } finally {
        key.fill(0)
    }

    override fun unwrap(purpose: String, wrapped: ByteArray): ByteArray = try {
        val n = wrapped[0].toInt()
        require(n in 12..16 && wrapped.size > 1 + n + 16)
        val c = Cipher.getInstance("AES/GCM/NoPadding")
        c.init(Cipher.DECRYPT_MODE, key(), GCMParameterSpec(128, wrapped, 1, n))
        c.updateAAD(purpose.toByteArray())
        c.doFinal(wrapped, 1 + n, wrapped.size - 1 - n)
    } catch (e: Exception) {
        throw FfiException.Internal()
    }
}
