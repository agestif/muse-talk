// Kunci aplikasi (App Lock) - plugin Tauri Android, Muse Talk, Fase 0 butir 0.7.
//
// Tujuan di repo fork:
//   src-tauri/plugins/app-lock/android/src/main/java/com/agestif/musetalk/applock/AppLockPlugin.kt
// Dependensi: lihat kotlin/plugin-build-files.md
//   (androidx.biometric, androidx.security:security-crypto).
// Pola yang diikuti: AccountSessionPlugin.kt di plugin account-session
//   (@TauriPlugin, @Command, @InvokeArg, JSObject, activity dari Plugin).
//
// Prinsip (lihat app-lock.md bagian 3):
// - PIN TIDAK PERNAH disimpan. Yang disimpan: salt + hash PBKDF2-HMAC-SHA256
//   600.000 iterasi (pin_verifier) dan rahasia buka 32 byte acak yang
//   terenkripsi (pin_wrapped_secret dengan kunci turunan PIN,
//   bio_wrapped_secret dengan kunci Keystore wajib biometric).
// - Semua materi kunci hidup di EncryptedSharedPreferences (MasterKey
//   AES256_GCM, didukung Keystore). Kunci biometric hidup di Android Keystore
//   dan tidak bisa diekstrak (setUserAuthenticationRequired + invalidated
//   bila sidik jari baru didaftarkan).
// - PIN diterima lewat argumen invoke (IPC lokal di dalam app) dan tidak
//   pernah ditulis ke log atau ke disk.
// - Syarat OS: Android 8.0 (API 26) ke atas untuk PBKDF2-HMAC-SHA256.
//   Di bawah API 26, getStatus mengembalikan configured=false dan alasan
//   "unsupported_os", dan kunci tidak bisa diaktifkan. Biometric kuat
//   (BIOMETRIC_STRONG) dinilai BiometricManager apa adanya.
//
// PERINGATAN VERIFIKASI (belum diuji di perangkat, lihat app-lock.md V1-V14):
// - BiometricPrompt butuh FragmentActivity. Bila activity Tauri di perangkat
//   bukan FragmentActivity, promptBiometric mengembalikan error dan kunci
//   berjalan mode PIN saja. Uji V3 membuktikan ini di HP Adna.
// - Perilaku lockout dan invalidasi enrollment berbeda antar vendor
//   (khususnya MIUI/POCO). Uji V5 dan V8.

package com.agestif.musetalk.applock

import android.app.Activity
import android.os.Build
import android.view.WindowManager
import androidx.biometric.BiometricManager
import androidx.biometric.BiometricPrompt
import androidx.core.content.ContextCompat
import androidx.fragment.app.FragmentActivity
import androidx.security.crypto.EncryptedSharedPreferences
import androidx.security.crypto.MasterKey
import app.tauri.annotation.Command
import app.tauri.annotation.InvokeArg
import app.tauri.annotation.TauriPlugin
import app.tauri.plugin.Invoke
import app.tauri.plugin.JSObject
import app.tauri.plugin.Plugin
import java.security.KeyStore
import java.security.MessageDigest
import java.security.SecureRandom
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.SecretKeyFactory
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.PBEKeySpec
import javax.crypto.spec.SecretKeySpec
import android.util.Base64 as AndroidBase64

// ---------------------------------------------------------------------------
// Argumen invoke (mengikuti pola @InvokeArg di AccountSessionPlugin.kt)
// ---------------------------------------------------------------------------

@InvokeArg
class PinArgs {
    var pin: String = ""
}

@InvokeArg
class ChangePinArgs {
    var currentPin: String = ""
    var newPin: String = ""
}

@InvokeArg
class RewrapPinArgs {
    var newPin: String = ""
    var sessionSecretBase64: String = ""
}

@InvokeArg
class SetBiometricArgs {
    var enabled: Boolean = false
    var pin: String = ""
}

@InvokeArg
class SecureFlagArgs {
    var enabled: Boolean = false
}

// ---------------------------------------------------------------------------
// Konstanta
// ---------------------------------------------------------------------------

internal object AppLockConst {
    const val PREFS_NAME = "musetalk_applock"
    const val KEYSTORE_ALIAS_BIO = "musetalk_applock_bio"
    const val KEY_CONFIGURED = "configured"
    const val KEY_PIN_SALT = "pin_salt_b64"
    const val KEY_PIN_HASH = "pin_hash_b64"
    const val KEY_PIN_WRAP_SALT = "pin_wrap_salt_b64"
    const val KEY_PIN_WRAPPED = "pin_wrapped_b64"
    const val KEY_BIO_WRAPPED = "bio_wrapped_b64"
    const val KEY_BIO_IV = "bio_iv_b64"
    const val KEY_BIO_ENROLLED = "bio_enrolled"
    const val KEY_FAILED_ATTEMPTS = "failed_attempts"
    const val KEY_LOCKOUT_UNTIL_MS = "lockout_until_ms"
    const val PBKDF2_ITERATIONS = 600_000
    const val GCM_TAG_BITS = 128
    const val GCM_IV_BYTES = 12
    const val SECRET_BYTES = 32
    val WEAK_PINS = setOf(
        "000000", "111111", "222222", "333333", "444444",
        "555555", "666666", "777777", "888888", "999999",
        "123456", "654321", "012345", "543210"
    )
}

// ---------------------------------------------------------------------------
// Plugin
// ---------------------------------------------------------------------------

@TauriPlugin
class AppLockPlugin(private val activity: Activity) : Plugin(activity) {

    // -- Penyimpanan terenkripsi (MasterKey AES256_GCM, Keystore-backed) --

    private fun prefs(): android.content.SharedPreferences {
        val masterKey = MasterKey.Builder(activity.applicationContext)
            .setKeyScheme(MasterKey.KeyScheme.AES256_GCM)
            .build()
        return EncryptedSharedPreferences.create(
            activity.applicationContext,
            AppLockConst.PREFS_NAME,
            masterKey,
            EncryptedSharedPreferences.PrefKeyEncryptionScheme.AES256_SIV,
            EncryptedSharedPreferences.PrefValueEncryptionScheme.AES256_GCM
        )
    }

    private fun supported(): Boolean = Build.VERSION.SDK_INT >= Build.VERSION_CODES.O

    // -- Util kripto (PIN tidak pernah keluar dari fungsi-fungsi ini) --

    private fun pbkdf2Sha256(password: String, salt: ByteArray): ByteArray {
        val spec = PBEKeySpec(
            password.toCharArray(), salt,
            AppLockConst.PBKDF2_ITERATIONS, 256
        )
        return SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256")
            .generateSecret(spec).encoded
    }

    private fun constantTimeEquals(a: ByteArray, b: ByteArray): Boolean {
        return MessageDigest.isEqual(a, b)
    }

    private fun b64(bytes: ByteArray): String =
        AndroidBase64.encodeToString(bytes, AndroidBase64.NO_WRAP)

    private fun unb64(text: String): ByteArray =
        AndroidBase64.decode(text, AndroidBase64.NO_WRAP)

    private fun randomBytes(n: Int): ByteArray {
        val out = ByteArray(n)
        SecureRandom().nextBytes(out)
        return out
    }

    private fun aesGcmEncrypt(key: ByteArray, plain: ByteArray): Pair<ByteArray, ByteArray> {
        val iv = randomBytes(AppLockConst.GCM_IV_BYTES)
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(
            Cipher.ENCRYPT_MODE,
            SecretKeySpec(key, "AES"),
            GCMParameterSpec(AppLockConst.GCM_TAG_BITS, iv)
        )
        return Pair(iv, cipher.doFinal(plain))
    }

    private fun aesGcmDecrypt(key: ByteArray, iv: ByteArray, cipherText: ByteArray): ByteArray {
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(
            Cipher.DECRYPT_MODE,
            SecretKeySpec(key, "AES"),
            GCMParameterSpec(AppLockConst.GCM_TAG_BITS, iv)
        )
        return cipher.doFinal(cipherText)
    }

    // -- Kunci Keystore untuk biometric --

    private fun keystore(): KeyStore {
        return KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
    }

    private fun bioKeyExists(): Boolean {
        return try {
            keystore().containsAlias(AppLockConst.KEYSTORE_ALIAS_BIO)
        } catch (_: Exception) {
            false
        }
    }

    private fun createBioKey() {
        val ks = keystore()
        if (ks.containsAlias(AppLockConst.KEYSTORE_ALIAS_BIO)) {
            ks.deleteEntry(AppLockConst.KEYSTORE_ALIAS_BIO)
        }
        val gen = KeyGenerator.getInstance(
            android.security.keystore.KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore"
        )
        val spec = android.security.keystore.KeyGenParameterSpec.Builder(
            AppLockConst.KEYSTORE_ALIAS_BIO,
            android.security.keystore.KeyProperties.PURPOSE_ENCRYPT
                or android.security.keystore.KeyProperties.PURPOSE_DECRYPT
        )
            .setBlockModes(android.security.keystore.KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(android.security.keystore.KeyProperties.ENCRYPTION_PADDING_NONE)
            .setKeySize(256)
            // Kunci hanya bisa dipakai sesudah autentikasi biometric yang sah.
            .setUserAuthenticationRequired(true)
            // Sidik jari baru yang didaftarkan membuat kunci ini tidak valid.
            // Itu perilaku yang benar: biometric nonaktif, PIN diminta lagi.
            .setInvalidatedByBiometricEnrollment(true)
            .build()
        gen.init(spec)
        gen.generateKey()
    }

    private fun deleteBioKey() {
        try {
            val ks = keystore()
            if (ks.containsAlias(AppLockConst.KEYSTORE_ALIAS_BIO)) {
                ks.deleteEntry(AppLockConst.KEYSTORE_ALIAS_BIO)
            }
        } catch (_: Exception) {
        }
    }

    // -- Lockout percobaan gagal --

    private fun lockoutDelayMs(failedAttempts: Int): Long {
        // Percobaan gagal ke-5: 30 detik, ke-6: 60 detik, ke-7: 120 detik,
        // ke-8 dan seterusnya: 300 detik (batas atas).
        return when {
            failedAttempts < 5 -> 0L
            failedAttempts == 5 -> 30_000L
            failedAttempts == 6 -> 60_000L
            failedAttempts == 7 -> 120_000L
            else -> 300_000L
        }
    }

    private fun recordFailure(p: android.content.SharedPreferences): Pair<Int, Long> {
        val attempts = p.getInt(AppLockConst.KEY_FAILED_ATTEMPTS, 0) + 1
        val delay = lockoutDelayMs(attempts)
        val until = if (delay > 0) System.currentTimeMillis() + delay else 0L
        p.edit()
            .putInt(AppLockConst.KEY_FAILED_ATTEMPTS, attempts)
            .putLong(AppLockConst.KEY_LOCKOUT_UNTIL_MS, until)
            .apply()
        return Pair(attempts, until)
    }

    private fun resetFailures(p: android.content.SharedPreferences) {
        p.edit()
            .putInt(AppLockConst.KEY_FAILED_ATTEMPTS, 0)
            .putLong(AppLockConst.KEY_LOCKOUT_UNTIL_MS, 0L)
            .apply()
    }

    private fun lockoutRemainingMs(p: android.content.SharedPreferences): Long {
        val until = p.getLong(AppLockConst.KEY_LOCKOUT_UNTIL_MS, 0L)
        val left = until - System.currentTimeMillis()
        return if (left > 0) left else 0L
    }

    // -- Status biometric --

    private fun biometricReason(): Triple<Boolean, Boolean, String> {
        if (!supported()) return Triple(false, false, "unsupported_os")
        val mgr = BiometricManager.from(activity.applicationContext)
        return when (mgr.canAuthenticate(BiometricManager.Authenticators.BIOMETRIC_STRONG)) {
            BiometricManager.BIOMETRIC_SUCCESS -> {
                val enrolled = prefs().getBoolean(AppLockConst.KEY_BIO_ENROLLED, false) && bioKeyExists()
                Triple(true, enrolled, "ok")
            }
            BiometricManager.BIOMETRIC_ERROR_NO_HARDWARE -> Triple(false, false, "no_hardware")
            BiometricManager.BIOMETRIC_ERROR_NONE_ENROLLED -> Triple(false, false, "none_enrolled")
            BiometricManager.BIOMETRIC_ERROR_HW_UNAVAILABLE -> Triple(false, false, "hw_unavailable")
            else -> Triple(false, false, "unknown")
        }
    }

    private fun isWeakPin(pin: String): Boolean {
        if (pin.length < 6 || pin.length > 8) return true
        if (!pin.all { it.isDigit() }) return true
        if (pin in AppLockConst.WEAK_PINS) return true
        val d = pin.map { it - '0' }
        val ascending = d.zipWithNext().all { (a, b) -> b == a + 1 }
        val descending = d.zipWithNext().all { (a, b) -> b + 1 == a }
        return ascending || descending
    }

    private fun unlockJson(
        unlocked: Boolean,
        secret: ByteArray?,
        failedAttempts: Int,
        lockoutUntilMs: Long,
        message: String,
        biometricInvalidated: Boolean = false
    ): JSObject {
        val out = JSObject()
        out.put("unlocked", unlocked)
        out.put("biometricInvalidated", biometricInvalidated)
        out.put("failedAttempts", failedAttempts)
        out.put("lockoutUntilMs", lockoutUntilMs)
        out.put("message", message)
        if (unlocked && secret != null) {
            // Rahasia buka dikirim ke Rust (IPC lokal di dalam app) supaya
            // masuk RAM AppLockState. Frontend TIDAK PERNAH menerima nilai ini:
            // Rust memakainya langsung dan tidak meneruskannya ke invoke result.
            out.put("sessionSecretBase64", b64(secret))
        }
        return out
    }

    // -- Command: status --

    @Command
    fun getStatus(invoke: Invoke) {
        try {
            if (!supported()) {
                val out = JSObject()
                out.put("configured", false)
                out.put("biometricAvailable", false)
                out.put("biometricEnrolled", false)
                out.put("biometricUnavailableReason", "unsupported_os")
                out.put("failedAttempts", 0)
                out.put("lockoutUntilMs", 0)
                invoke.resolve(out)
                return
            }
            val p = prefs()
            val (available, enrolled, reason) = biometricReason()
            val out = JSObject()
            out.put("configured", p.getBoolean(AppLockConst.KEY_CONFIGURED, false))
            out.put("biometricAvailable", available)
            out.put("biometricEnrolled", enrolled)
            out.put("biometricUnavailableReason", reason)
            out.put("failedAttempts", p.getInt(AppLockConst.KEY_FAILED_ATTEMPTS, 0))
            out.put("lockoutUntilMs", p.getLong(AppLockConst.KEY_LOCKOUT_UNTIL_MS, 0L))
            invoke.resolve(out)
        } catch (e: Exception) {
            invoke.reject("Gagal membaca status kunci: ${e.message}")
        }
    }

    @Command
    fun getBiometricStatus(invoke: Invoke) {
        try {
            val (available, enrolled, reason) = biometricReason()
            val out = JSObject()
            out.put("available", available)
            out.put("enrolled", enrolled)
            out.put("reason", reason)
            invoke.resolve(out)
        } catch (e: Exception) {
            invoke.reject("Gagal memeriksa biometric: ${e.message}")
        }
    }

    // -- Command: buat PIN pertama kali --

    @Command
    fun setupPin(invoke: Invoke) {
        try {
            val args = invoke.parseArgs(PinArgs::class.java)
            if (!supported()) {
                invoke.reject("Kunci aplikasi butuh Android 8.0 atau lebih baru.")
                return
            }
            if (isWeakPin(args.pin)) {
                invoke.reject("PIN terlalu mudah ditebak atau panjangnya salah (6-8 digit angka).")
                return
            }
            val p = prefs()
            if (p.getBoolean(AppLockConst.KEY_CONFIGURED, false)) {
                invoke.reject("PIN sudah dibuat. Pakai ubah PIN.")
                return
            }
            // Rahasia buka 32 byte acak: satu rahasia, dua jalan buka (PIN
            // dan biometric). Yang disimpan hanya versi terenkripsinya.
            val secret = randomBytes(AppLockConst.SECRET_BYTES)
            val pinSalt = randomBytes(16)
            val pinHash = pbkdf2Sha256(args.pin, pinSalt)
            val wrapSalt = randomBytes(16)
            val wrapKey = pbkdf2Sha256(args.pin, wrapSalt)
            val (iv, wrapped) = aesGcmEncrypt(wrapKey, secret)
            // IV disimpan bersama ciphertext (format: iv 12 byte + ciphertext).
            val combined = iv + wrapped
            p.edit()
                .putBoolean(AppLockConst.KEY_CONFIGURED, true)
                .putString(AppLockConst.KEY_PIN_SALT, b64(pinSalt))
                .putString(AppLockConst.KEY_PIN_HASH, b64(pinHash))
                .putString(AppLockConst.KEY_PIN_WRAP_SALT, b64(wrapSalt))
                .putString(AppLockConst.KEY_PIN_WRAPPED, b64(combined))
                .putInt(AppLockConst.KEY_FAILED_ATTEMPTS, 0)
                .putLong(AppLockConst.KEY_LOCKOUT_UNTIL_MS, 0L)
                .apply()
            invoke.resolve(unlockJson(true, secret, 0, 0L, "PIN dibuat."))
        } catch (e: Exception) {
            invoke.reject("Gagal membuat PIN: ${e.message}")
        }
    }

    // -- Command: verifikasi PIN (jalan buka utama bila biometric tidak ada) --

    @Command
    fun verifyPin(invoke: Invoke) {
        try {
            val args = invoke.parseArgs(PinArgs::class.java)
            if (!supported()) {
                invoke.reject("Kunci aplikasi butuh Android 8.0 atau lebih baru.")
                return
            }
            val p = prefs()
            if (!p.getBoolean(AppLockConst.KEY_CONFIGURED, false)) {
                invoke.reject("Kunci belum dikonfigurasi.")
                return
            }
            val remaining = lockoutRemainingMs(p)
            if (remaining > 0) {
                val out = unlockJson(
                    false, null,
                    p.getInt(AppLockConst.KEY_FAILED_ATTEMPTS, 0),
                    p.getLong(AppLockConst.KEY_LOCKOUT_UNTIL_MS, 0L),
                    "Terkunci sementara. Coba lagi dalam ${remaining / 1000} detik."
                )
                invoke.resolve(out)
                return
            }
            val salt = unb64(p.getString(AppLockConst.KEY_PIN_SALT, "") ?: "")
            val expected = unb64(p.getString(AppLockConst.KEY_PIN_HASH, "") ?: "")
            val got = pbkdf2Sha256(args.pin, salt)
            if (!constantTimeEquals(got, expected)) {
                val (attempts, until) = recordFailure(p)
                val msg = if (until > 0) {
                    "PIN salah. Terkunci sementara selama ${(until - System.currentTimeMillis()) / 1000} detik."
                } else {
                    "PIN salah, coba lagi (sisa ${5 - attempts} kali sebelum lockout)."
                }
                invoke.resolve(unlockJson(false, null, attempts, until, msg))
                return
            }
            // PIN benar: turunkan kunci, buka rahasia, reset hitungan gagal.
            val wrapSalt = unb64(p.getString(AppLockConst.KEY_PIN_WRAP_SALT, "") ?: "")
            val combined = unb64(p.getString(AppLockConst.KEY_PIN_WRAPPED, "") ?: "")
            val wrapKey = pbkdf2Sha256(args.pin, wrapSalt)
            val iv = combined.copyOfRange(0, AppLockConst.GCM_IV_BYTES)
            val cipherText = combined.copyOfRange(AppLockConst.GCM_IV_BYTES, combined.size)
            val secret = aesGcmDecrypt(wrapKey, iv, cipherText)
            resetFailures(p)
            invoke.resolve(unlockJson(true, secret, 0, 0L, "PIN benar."))
        } catch (e: Exception) {
            // Gagal dekripsi (ciphertext rusak) diperlakukan sebagai PIN salah,
            // bukan sebagai crash: jangan bocorkan detail kripto ke pemanggil.
            invoke.reject("Gagal memeriksa PIN.")
        }
    }

    // -- Command: ubah PIN (butuh PIN lama yang benar) --

    @Command
    fun changePin(invoke: Invoke) {
        try {
            val args = invoke.parseArgs(ChangePinArgs::class.java)
            if (!supported()) {
                invoke.reject("Kunci aplikasi butuh Android 8.0 atau lebih baru.")
                return
            }
            if (isWeakPin(args.newPin)) {
                invoke.reject("PIN baru terlalu mudah ditebak atau panjangnya salah (6-8 digit angka).")
                return
            }
            if (args.currentPin == args.newPin) {
                invoke.reject("PIN baru sama dengan PIN lama.")
                return
            }
            val p = prefs()
            if (!p.getBoolean(AppLockConst.KEY_CONFIGURED, false)) {
                invoke.reject("Kunci belum dikonfigurasi.")
                return
            }
            val salt = unb64(p.getString(AppLockConst.KEY_PIN_SALT, "") ?: "")
            val expected = unb64(p.getString(AppLockConst.KEY_PIN_HASH, "") ?: "")
            val got = pbkdf2Sha256(args.currentPin, salt)
            if (!constantTimeEquals(got, expected)) {
                invoke.reject("PIN lama salah.")
                return
            }
            // Buka rahasia dengan PIN lama, bungkus ulang dengan PIN baru.
            val wrapSaltOld = unb64(p.getString(AppLockConst.KEY_PIN_WRAP_SALT, "") ?: "")
            val combinedOld = unb64(p.getString(AppLockConst.KEY_PIN_WRAPPED, "") ?: "")
            val wrapKeyOld = pbkdf2Sha256(args.currentPin, wrapSaltOld)
            val secret = aesGcmDecrypt(
                wrapKeyOld,
                combinedOld.copyOfRange(0, AppLockConst.GCM_IV_BYTES),
                combinedOld.copyOfRange(AppLockConst.GCM_IV_BYTES, combinedOld.size)
            )
            val newSalt = randomBytes(16)
            val newHash = pbkdf2Sha256(args.newPin, newSalt)
            val newWrapSalt = randomBytes(16)
            val newWrapKey = pbkdf2Sha256(args.newPin, newWrapSalt)
            val (iv, wrapped) = aesGcmEncrypt(newWrapKey, secret)
            p.edit()
                .putString(AppLockConst.KEY_PIN_SALT, b64(newSalt))
                .putString(AppLockConst.KEY_PIN_HASH, b64(newHash))
                .putString(AppLockConst.KEY_PIN_WRAP_SALT, b64(newWrapSalt))
                .putString(AppLockConst.KEY_PIN_WRAPPED, b64(iv + wrapped))
                .apply()
            // Biometric tidak ikut berubah: bio_wrapped_secret membungkus
            // rahasia yang sama, jadi tetap valid sesudah ganti PIN.
            val out = JSObject()
            out.put("ok", true)
            invoke.resolve(out)
        } catch (e: Exception) {
            invoke.reject("Gagal mengubah PIN.")
        }
    }

    // -- Command: bungkus ulang rahasia dengan PIN baru (lupa PIN, Jalan A) --
    // Dipanggil Rust HANYA bila sesi sedang UNLOCKED lewat biometric (Rust
    // memeriksa unlocked_via sebelum memanggil). Kotlin tidak memeriksa PIN
    // lama di sini karena PIN lama itulah yang dilupakan. Rahasia buka
    // diterima lewat argumen invoke (IPC lokal di dalam app) dan tidak
    // pernah disimpan.

    @Command
    fun rewrapPin(invoke: Invoke) {
        try {
            val args = invoke.parseArgs(RewrapPinArgs::class.java)
            if (!supported()) {
                invoke.reject("Kunci aplikasi butuh Android 8.0 atau lebih baru.")
                return
            }
            if (isWeakPin(args.newPin)) {
                invoke.reject("PIN baru terlalu mudah ditebak atau panjangnya salah (6-8 digit angka).")
                return
            }
            val p = prefs()
            if (!p.getBoolean(AppLockConst.KEY_CONFIGURED, false)) {
                invoke.reject("Kunci belum dikonfigurasi.")
                return
            }
            val secret = try {
                unb64(args.sessionSecretBase64)
            } catch (_: Exception) {
                invoke.reject("Rahasia buka tidak valid.")
                return
            }
            if (secret.size != AppLockConst.SECRET_BYTES) {
                invoke.reject("Rahasia buka tidak valid.")
                return
            }
            val newSalt = randomBytes(16)
            val newHash = pbkdf2Sha256(args.newPin, newSalt)
            val newWrapSalt = randomBytes(16)
            val newWrapKey = pbkdf2Sha256(args.newPin, newWrapSalt)
            val (iv, wrapped) = aesGcmEncrypt(newWrapKey, secret)
            p.edit()
                .putString(AppLockConst.KEY_PIN_SALT, b64(newSalt))
                .putString(AppLockConst.KEY_PIN_HASH, b64(newHash))
                .putString(AppLockConst.KEY_PIN_WRAP_SALT, b64(newWrapSalt))
                .putString(AppLockConst.KEY_PIN_WRAPPED, b64(iv + wrapped))
                .putInt(AppLockConst.KEY_FAILED_ATTEMPTS, 0)
                .putLong(AppLockConst.KEY_LOCKOUT_UNTIL_MS, 0L)
                .apply()
            // Biometric tetap valid: bio_wrapped_secret membungkus rahasia
            // yang sama, yang tidak berubah saat ganti PIN.
            val out = JSObject()
            out.put("ok", true)
            invoke.resolve(out)
        } catch (e: Exception) {
            invoke.reject("Gagal mereset PIN.")
        }
    }

    // -- Command: aktif/nonaktifkan biometric (butuh bukti PIN) --

    @Command
    fun setBiometricEnabled(invoke: Invoke) {
        try {
            val args = invoke.parseArgs(SetBiometricArgs::class.java)
            if (!supported()) {
                invoke.reject("Kunci aplikasi butuh Android 8.0 atau lebih baru.")
                return
            }
            val p = prefs()
            if (!p.getBoolean(AppLockConst.KEY_CONFIGURED, false)) {
                invoke.reject("Buat PIN dulu sebelum mengaktifkan sidik jari.")
                return
            }
            // Bukti PIN dulu (pemilik yang sah), sebelum mengubah apa pun.
            val salt = unb64(p.getString(AppLockConst.KEY_PIN_SALT, "") ?: "")
            val expected = unb64(p.getString(AppLockConst.KEY_PIN_HASH, "") ?: "")
            if (!constantTimeEquals(pbkdf2Sha256(args.pin, salt), expected)) {
                invoke.reject("PIN salah.")
                return
            }
            if (!args.enabled) {
                deleteBioKey()
                p.edit()
                    .putBoolean(AppLockConst.KEY_BIO_ENROLLED, false)
                    .remove(AppLockConst.KEY_BIO_WRAPPED)
                    .remove(AppLockConst.KEY_BIO_IV)
                    .apply()
                val out = JSObject()
                out.put("ok", true)
                invoke.resolve(out)
                return
            }
            val (available, _, _) = biometricReason()
            if (!available) {
                invoke.reject("Biometric kuat tidak tersedia di HP ini.")
                return
            }
            // Buka rahasia dengan PIN, bungkus dengan kunci Keystore baru.
            val wrapSalt = unb64(p.getString(AppLockConst.KEY_PIN_WRAP_SALT, "") ?: "")
            val combined = unb64(p.getString(AppLockConst.KEY_PIN_WRAPPED, "") ?: "")
            val wrapKey = pbkdf2Sha256(args.pin, wrapSalt)
            val secret = aesGcmDecrypt(
                wrapKey,
                combined.copyOfRange(0, AppLockConst.GCM_IV_BYTES),
                combined.copyOfRange(AppLockConst.GCM_IV_BYTES, combined.size)
            )
            createBioKey()
            val key = keystore().getKey(AppLockConst.KEYSTORE_ALIAS_BIO, null) as SecretKey
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(Cipher.ENCRYPT_MODE, key)
            val cipherText = cipher.doFinal(secret)
            p.edit()
                .putString(AppLockConst.KEY_BIO_WRAPPED, b64(cipherText))
                .putString(AppLockConst.KEY_BIO_IV, b64(cipher.iv))
                .putBoolean(AppLockConst.KEY_BIO_ENROLLED, true)
                .apply()
            val out = JSObject()
            out.put("ok", true)
            invoke.resolve(out)
        } catch (e: Exception) {
            deleteBioKey()
            invoke.reject("Gagal mengaktifkan sidik jari.")
        }
    }

    // -- Command: buka dengan biometric (BiometricPrompt + CryptoObject) --

    @Command
    fun promptBiometric(invoke: Invoke) {
        try {
            if (!supported()) {
                invoke.reject("Kunci aplikasi butuh Android 8.0 atau lebih baru.")
                return
            }
            val p = prefs()
            if (!p.getBoolean(AppLockConst.KEY_CONFIGURED, false)) {
                invoke.reject("Kunci belum dikonfigurasi.")
                return
            }
            val (available, enrolled, _) = biometricReason()
            if (!available || !enrolled) {
                invoke.reject("Sidik jari belum diaktifkan. Pakai PIN.")
                return
            }
            val wrapped = unb64(p.getString(AppLockConst.KEY_BIO_WRAPPED, "") ?: "")
            val iv = unb64(p.getString(AppLockConst.KEY_BIO_IV, "") ?: "")
            val key = try {
                keystore().getKey(AppLockConst.KEYSTORE_ALIAS_BIO, null) as SecretKey
            } catch (e: Exception) {
                // Kunci Keystore tidak valid lagi (mis. sidik jari baru
                // didaftarkan): biometric nonaktif, minta PIN.
                deleteBioKey()
                p.edit().putBoolean(AppLockConst.KEY_BIO_ENROLLED, false).apply()
                val out = unlockJson(
                    false, null, 0, 0L,
                    "Sidik jari berubah. Masukkan PIN lalu aktifkan lagi.",
                    biometricInvalidated = true
                )
                invoke.resolve(out)
                return
            }
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(
                Cipher.DECRYPT_MODE, key,
                GCMParameterSpec(AppLockConst.GCM_TAG_BITS, iv)
            )
            val fragmentActivity = activity as? FragmentActivity
            if (fragmentActivity == null) {
                // TODO verifikasi V3: activity Tauri harus FragmentActivity.
                // Bila bukan, biometric tidak bisa tampil dan kunci jalan PIN.
                invoke.reject("Biometric tidak bisa tampil di activity ini. Pakai PIN.")
                return
            }
            val promptInfo = BiometricPrompt.PromptInfo.Builder()
                .setTitle("Buka Muse Talk")
                .setSubtitle("Tempel sidik jari untuk membuka")
                .setNegativeButtonText("Pakai PIN")
                .setAllowedAuthenticators(BiometricManager.Authenticators.BIOMETRIC_STRONG)
                .build()
            val prompt = BiometricPrompt(
                fragmentActivity,
                // ContextCompat, bukan activity.mainExecutor: mainExecutor
                // baru ada di API 28, sedangkan kunci mendukung API 26+.
                ContextCompat.getMainExecutor(activity),
                object : BiometricPrompt.AuthenticationCallback() {
                    override fun onAuthenticationSucceeded(
                        result: BiometricPrompt.AuthenticationResult
                    ) {
                        try {
                            val usedCipher = result.cryptoObject?.cipher ?: cipher
                            val secret = usedCipher.doFinal(wrapped)
                            resetFailures(p)
                            invoke.resolve(unlockJson(true, secret, 0, 0L, "Sidik jari cocok."))
                        } catch (e: Exception) {
                            invoke.resolve(
                                unlockJson(false, null, 0, 0L, "Gagal membuka dengan sidik jari.")
                            )
                        }
                    }

                    override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
                        // ERROR_LOCKOUT (sistem mengunci biometric sementara)
                        // dan ERROR_USER_CANCELED sama-sama berarti: tampilkan
                        // keypad PIN. Tidak ada hitungan gagal di sisi kita.
                        val msg = when (errorCode) {
                            BiometricPrompt.ERROR_LOCKOUT,
                            BiometricPrompt.ERROR_LOCKOUT_PERMANENT ->
                                "Sidik jari terkunci sementara. Pakai PIN."
                            BiometricPrompt.ERROR_NEGATIVE_BUTTON,
                            BiometricPrompt.ERROR_USER_CANCELED ->
                                "Dibatalkan. Pakai PIN."
                            else -> "Sidik jari gagal. Pakai PIN."
                        }
                        invoke.resolve(unlockJson(false, null, 0, 0L, msg))
                    }

                    override fun onAuthenticationFailed() {
                        // Satu sidik jari salah: sistem yang menghitung, kita
                        // hanya memberi tahu frontend untuk tetap menampilkan
                        // prompt (sistem menampilkan getarannya sendiri).
                    }
                }
            )
            activity.runOnUiThread {
                prompt.authenticate(promptInfo, BiometricPrompt.CryptoObject(cipher))
            }
        } catch (e: Exception) {
            invoke.reject("Gagal menampilkan sidik jari: ${e.message}")
        }
    }

    // -- Command: FLAG_SECURE (thumbnail recent-apps gelap saat terkunci) --

    @Command
    fun setSecureFlag(invoke: Invoke) {
        try {
            val args = invoke.parseArgs(SecureFlagArgs::class.java)
            activity.runOnUiThread {
                if (args.enabled) {
                    activity.window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
                } else {
                    activity.window.clearFlags(WindowManager.LayoutParams.FLAG_SECURE)
                }
            }
            val out = JSObject()
            out.put("ok", true)
            invoke.resolve(out)
        } catch (e: Exception) {
            invoke.reject("Gagal mengatur FLAG_SECURE: ${e.message}")
        }
    }

    // -- Command: hapus SEMUA materi kunci (dipakai: matikan kunci + lupa PIN) --
    // TIDAK menghapus akun. Penghapusan akun dilakukan frontend lewat
    // remove_account yang sudah ada (lihat app-lock.md bagian 6).

    @Command
    fun clearAll(invoke: Invoke) {
        try {
            deleteBioKey()
            prefs().edit().clear().apply()
            val out = JSObject()
            out.put("ok", true)
            invoke.resolve(out)
        } catch (e: Exception) {
            invoke.reject("Gagal menghapus kunci: ${e.message}")
        }
    }
}
