package com.agestif.musetalk

import android.app.Activity
import android.content.Intent
import android.os.Bundle

class OAuthCallbackActivity : Activity() {
    companion object {
        // FASE 0 (25): hanya tiga skema ini yang boleh diteruskan sebagai
        // callback OAuth. Skema lain (termasuk http/https) DITOLAK di sini,
        // sebelum sampai ke Rust. Validasi state/nonce tetap di Rust
        // (Hark: session_manager.rs:8668-8690; Dot: :10918, :10999;
        // Cue: handle_cue_desktop_callback, nonce sekali pakai di
        // cue_login_state.nonces dengan fallback latest_uuid).
        private val ALLOWED_CALLBACK_SCHEMES = setOf("hark-desktop", "cue", "cuedev")
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        handleCallbackIntent(intent)
    }

    override fun onNewIntent(intent: Intent?) {
        super.onNewIntent(intent)
        handleCallbackIntent(intent)
    }

    private fun handleCallbackIntent(intent: Intent?) {
        runCatching {
            val callbackUrl = intent?.dataString?.trim().orEmpty()
            if (callbackUrl.isNotEmpty()) {
                val scheme = runCatching {
                    android.net.Uri.parse(callbackUrl).scheme?.lowercase()
                }.getOrNull()
                if (scheme != null && scheme in ALLOWED_CALLBACK_SCHEMES) {
                    AccountSessionCoordinator.emitOAuthCallback(callbackUrl)
                } else {
                    // Tolak diam-diam + catat (tanpa isi URL lengkap bila
                    // membawa token; hanya skemanya).
                    android.util.Log.w(
                        "OAuthCallback",
                        "Callback ditolak: skema tidak diizinkan: ${scheme ?: "(kosong)"}",
                    )
                }
            }
            packageManager.getLaunchIntentForPackage(packageName)?.apply {
                addFlags(
                    Intent.FLAG_ACTIVITY_CLEAR_TOP or
                        Intent.FLAG_ACTIVITY_SINGLE_TOP or
                        Intent.FLAG_ACTIVITY_NEW_TASK,
                )
                startActivity(this)
            }
        }
        finish()
    }
}
