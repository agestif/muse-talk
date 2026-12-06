package com.agestif.musetalk

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.Base64
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/**
 * StoreKeyManager, Bungkus DEK store dengan AndroidKeyStore (Fase 0, fix a).
 *
 * - Kunci pembungkus: AES/GCM di AndroidKeyStore, alias `muse_talk_store_key`.
 * - DEK (32 byte acak) dihasilkan di Rust (`store_crypto::generate_dek`),
 *   dikirim ke plugin sebagai Base64, dibungkus di sini, lalu wrapped-DEK
 *   disimpan di SharedPreferences (`muse_talk_store`, key `wrapped_dek_b64`).
 * - DEK plaintext TIDAK PERNAH ditulis ke disk; hanya ada di memori Rust
 *   selama sesi berjalan.
 * - Fallback: bila KeyStore tidak tersedia (emulator lama / perangkat tanpa
 *   hardware backing), [isAvailable] false dan plugin menolak (fail closed).
 *
 * Wiring (PENDING, Fase 1): plugin Tauri `getStoreDek` / `storeWrappedDek`
 * memanggil fungsi di sini lewat JNI bridge; nama channel plugin disamakan
 * saat implementasi plugin (lihat fix-audit-a-store-encryption.md §4c).
 */
object StoreKeyManager {
    private const val KEYSTORE_PROVIDER = "AndroidKeyStore"
    private const val KEY_ALIAS = "muse_talk_store_key"
    private const val PREFS_NAME = "muse_talk_store"
    private const val PREF_WRAPPED_DEK = "wrapped_dek_b64"
    private const val GCM_TAG_BITS = 128
    private const val IV_LEN = 12

    /** True bila AndroidKeyStore tersedia dan kunci pembungkus bisa dibuat. */
    fun isAvailable(context: Context): Boolean {
        return try {
            ensureWrappingKey()
            true
        } catch (_: Exception) {
            false
        }
    }

    /** Bungkus DEK (Base64) -> wrapped-DEK (Base64), lalu simpan ke prefs. */
    fun storeWrappedDek(context: Context, dekB64: String): Boolean {
        return try {
            val dek = Base64.decode(dekB64, Base64.NO_WRAP)
            require(dek.size == 32) { "DEK harus 32 byte" }
            val wrappingKey = ensureWrappingKey()
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(Cipher.ENCRYPT_MODE, wrappingKey)
            val iv = cipher.iv
            require(iv.size == IV_LEN) { "IV GCM harus 12 byte" }
            val wrapped = cipher.doFinal(dek)
            // Format simpanan: iv(12) || wrapped
            val combined = iv + wrapped
            val combinedB64 = Base64.encodeToString(combined, Base64.NO_WRAP)
            context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
                .edit().putString(PREF_WRAPPED_DEK, combinedB64).apply()
            true
        } catch (_: Exception) {
            false
        }
    }

    /** Ambil wrapped-DEK dari prefs, buka bungkusnya -> DEK (Base64). Null bila gagal. */
    fun getStoreDek(context: Context): String? {
        return try {
            val combinedB64 = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
                .getString(PREF_WRAPPED_DEK, null) ?: return null
            val combined = Base64.decode(combinedB64, Base64.NO_WRAP)
            require(combined.size > IV_LEN) { "wrapped DEK rusak" }
            val iv = combined.copyOfRange(0, IV_LEN)
            val wrapped = combined.copyOfRange(IV_LEN, combined.size)
            val wrappingKey = ensureWrappingKey()
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            val spec = GCMParameterSpec(GCM_TAG_BITS, iv)
            cipher.init(Cipher.DECRYPT_MODE, wrappingKey, spec)
            val dek = cipher.doFinal(wrapped)
            require(dek.size == 32) { "DEK hasil unwrap bukan 32 byte" }
            Base64.encodeToString(dek, Base64.NO_WRAP)
        } catch (_: Exception) {
            null
        }
    }

    /** Hapus wrapped-DEK dari prefs (dipakai saat reset / hapus semua akun). */
    fun clearWrappedDek(context: Context) {
        context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            .edit().remove(PREF_WRAPPED_DEK).apply()
    }

    private fun ensureWrappingKey(): SecretKey {
        val keyStore = KeyStore.getInstance(KEYSTORE_PROVIDER)
        keyStore.load(null)
        val existing = keyStore.getKey(KEY_ALIAS, null) as? SecretKey
        if (existing != null) return existing
        val keyGen = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, KEYSTORE_PROVIDER)
        val spec = KeyGenParameterSpec.Builder(
            KEY_ALIAS,
            KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT
        )
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setRandomizedEncryptionRequired(true)
            .build()
        keyGen.init(spec)
        return keyGen.generateKey()
    }
}
