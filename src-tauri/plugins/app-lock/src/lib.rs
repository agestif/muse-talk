// Bridge Rust ke plugin Tauri "app-lock" (Android).
//
// Tujuan di repo fork: src-tauri/plugins/app-lock/src/lib.rs
// Pola yang diikuti: src-tauri/plugins/account-session/src/lib.rs
// (MobileSessionBridge + run_mobile_plugin_async, camelCase JSON).
//
// Bagian Android (bridge + fungsi plugin) di-gate
// #[cfg(target_os = "android")]. Tapi `init` di bawah TIDAK di-gate dan
// main crate memanggilnya di semua platform (lib.rs:1946), jadi file ini
// DIKOMPILASI juga di desktop/iOS (Linux CI): di sana `init` mengembalikan
// plugin kosong dan app_lock.rs memakai jalur fallback sendiri. Jangan beri
// `#[cfg(...)]` pada import yang dipakai `init` (Runtime, TauriPlugin,
// Builder); itu pernah membuat cargo check gagal di Linux (run 29).
//
// Registrasi plugin (lihat kotlin/plugin-build-files.md):
//   api.register_android_plugin("com.agestif.musetalk.applock", "AppLockPlugin")
// Nama paket harus sama dengan namespace gradle plugin setelah rebrand
// (Fase 0.6: identifier com.agestif.musetalk). Bila rebrand memakai nama lain,
// ubah string registrasi di sini dan package Kotlin di AppLockPlugin.kt.

#[cfg(target_os = "android")]
use serde::{Deserialize, Serialize};
// `init` di bawah TIDAK di-gate, jadi `Runtime`, `TauriPlugin`, dan
// `Builder` harus tersedia di semua platform. `AppHandle`, `Manager`, dan
// `PluginHandle` hanya dipakai kode yang di-gate Android, jadi tetap di-gate.
use tauri::{
    plugin::{Builder, TauriPlugin},
    Runtime,
};
#[cfg(target_os = "android")]
use tauri::{plugin::PluginHandle, AppHandle, Manager};

#[cfg(target_os = "android")]
pub struct AppLockBridge<R: Runtime>(pub PluginHandle<R>);

/// Registrasi plugin. Di Android, daftarkan plugin Kotlin. Di luar Android
/// (desktop/iOS) plugin ini kosong: app_lock.rs memakai jalur fallback
/// sendiri, dan command biometric mengembalikan "unsupported_os".
pub fn init<R: Runtime>() -> TauriPlugin<R> {
    Builder::new("app-lock")
        .setup(|app, api| {
            #[cfg(target_os = "android")]
            {
                let handle =
                    api.register_android_plugin("com.agestif.musetalk.applock", "AppLockPlugin")?;
                app.manage(AppLockBridge(handle));
            }
            #[cfg(not(target_os = "android"))]
            let _ = (app, api);
            Ok(())
        })
        .build()
}

// ---------------------------------------------------------------------------
// Tipe wire (camelCase, sama seperti yang dikirim Kotlin lewat JSObject)
// ---------------------------------------------------------------------------

/// Status mentah dari Kotlin. `session_secret` TIDAK PERNAH dikirim di sini.
#[cfg(target_os = "android")]
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PluginLockStatus {
    pub configured: bool,
    pub biometric_available: bool,
    pub biometric_enrolled: bool,
    #[serde(default)]
    pub biometric_unavailable_reason: String,
    #[serde(default)]
    pub failed_attempts: u32,
    #[serde(default)]
    pub lockout_until_ms: u64,
}

/// Hasil satu percobaan buka (PIN atau biometric).
/// `session_secret_base64` hanya ada bila unlocked == true: rahasia buka
/// 32 byte dalam base64, yang langsung didekode ke [u8; 32] dan masuk RAM
/// AppLockState. Frontend tidak pernah menerima nilai ini.
#[cfg(target_os = "android")]
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PluginUnlockResponse {
    pub unlocked: bool,
    #[serde(default)]
    pub biometric_invalidated: bool,
    #[serde(default)]
    pub failed_attempts: u32,
    #[serde(default)]
    pub lockout_until_ms: u64,
    #[serde(default)]
    pub message: String,
    #[serde(default)]
    pub session_secret_base64: Option<String>,
}

/// Hasil yang dipakai app_lock.rs (rahasia sudah didekode).
#[cfg(target_os = "android")]
pub struct UnlockOutcome {
    pub unlocked: bool,
    pub biometric_invalidated: bool,
    pub failed_attempts: u32,
    pub lockout_until_ms: u64,
    pub message: String,
    pub session_secret: Option<[u8; 32]>,
}

#[cfg(target_os = "android")]
fn decode_unlock(raw: PluginUnlockResponse) -> Result<UnlockOutcome, String> {
    let session_secret = match raw.session_secret_base64 {
        Some(b64) => {
            use base64::Engine;
            let bytes = base64::engine::general_purpose::STANDARD
                .decode(&b64)
                .map_err(|_| "Rahasia buka dari plugin tidak valid.".to_string())?;
            if bytes.len() != 32 {
                return Err("Rahasia buka dari plugin panjangnya salah.".to_string());
            }
            let mut arr = [0u8; 32];
            arr.copy_from_slice(&bytes);
            Some(arr)
        }
        None => None,
    };
    if raw.unlocked && session_secret.is_none() {
        return Err("Plugin mengaku terbuka tanpa rahasia buka.".to_string());
    }
    Ok(UnlockOutcome {
        unlocked: raw.unlocked,
        biometric_invalidated: raw.biometric_invalidated,
        failed_attempts: raw.failed_attempts,
        lockout_until_ms: raw.lockout_until_ms,
        message: raw.message,
        session_secret,
    })
}

// Fungsi-fungsi di bawah mengikuti pola account-session: ambil state
// AppLockBridge lalu panggil run_mobile_plugin_async langsung di tempat.

#[cfg(target_os = "android")]
pub async fn get_status(app: &AppHandle) -> Result<PluginLockStatus, String> {
    let bridge = app.state::<AppLockBridge<tauri::Wry>>();
    bridge
        .0
        .run_mobile_plugin_async("getStatus", serde_json::json!({}))
        .await
        .map_err(|e| e.to_string())
}

#[cfg(target_os = "android")]
pub async fn setup_pin(app: &AppHandle, pin: &str) -> Result<[u8; 32], String> {
    let bridge = app.state::<AppLockBridge<tauri::Wry>>();
    let raw: PluginUnlockResponse = bridge
        .0
        .run_mobile_plugin_async("setupPin", serde_json::json!({ "pin": pin }))
        .await
        .map_err(|e| e.to_string())?;
    let out = decode_unlock(raw)?;
    out.session_secret
        .ok_or_else(|| "Setup PIN gagal: tidak ada rahasia buka.".to_string())
}

#[cfg(target_os = "android")]
pub async fn verify_pin(app: &AppHandle, pin: &str) -> Result<UnlockOutcome, String> {
    let bridge = app.state::<AppLockBridge<tauri::Wry>>();
    let raw: PluginUnlockResponse = bridge
        .0
        .run_mobile_plugin_async("verifyPin", serde_json::json!({ "pin": pin }))
        .await
        .map_err(|e| e.to_string())?;
    decode_unlock(raw)
}

#[cfg(target_os = "android")]
pub async fn change_pin(app: &AppHandle, current_pin: &str, new_pin: &str) -> Result<(), String> {
    let bridge = app.state::<AppLockBridge<tauri::Wry>>();
    bridge
        .0
        .run_mobile_plugin_async::<serde_json::Value>(
            "changePin",
            serde_json::json!({ "currentPin": current_pin, "newPin": new_pin }),
        )
        .await
        .map(|_| ())
        .map_err(|e| e.to_string())
}

/// Status biometric mentah dari Kotlin. app_lock.rs memetakannya ke
/// tipenya sendiri (crate::app_lock::BiometricStatus).
#[cfg(target_os = "android")]
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PluginBiometricStatus {
    pub available: bool,
    pub enrolled: bool,
    #[serde(default)]
    pub reason: String,
}

#[cfg(target_os = "android")]
pub async fn biometric_status(app: &AppHandle) -> Result<PluginBiometricStatus, String> {
    let bridge = app.state::<AppLockBridge<tauri::Wry>>();
    bridge
        .0
        .run_mobile_plugin_async("getBiometricStatus", serde_json::json!({}))
        .await
        .map_err(|e| e.to_string())
}

#[cfg(target_os = "android")]
pub async fn prompt_biometric(app: &AppHandle) -> Result<UnlockOutcome, String> {
    let bridge = app.state::<AppLockBridge<tauri::Wry>>();
    let raw: PluginUnlockResponse = bridge
        .0
        .run_mobile_plugin_async("promptBiometric", serde_json::json!({}))
        .await
        .map_err(|e| e.to_string())?;
    decode_unlock(raw)
}

#[cfg(target_os = "android")]
pub async fn set_biometric_enabled(
    app: &AppHandle,
    enabled: bool,
    pin: &str,
) -> Result<(), String> {
    let bridge = app.state::<AppLockBridge<tauri::Wry>>();
    bridge
        .0
        .run_mobile_plugin_async::<serde_json::Value>(
            "setBiometricEnabled",
            serde_json::json!({ "enabled": enabled, "pin": pin }),
        )
        .await
        .map(|_| ())
        .map_err(|e| e.to_string())
}

#[cfg(target_os = "android")]
pub async fn clear_all(app: &AppHandle) -> Result<(), String> {
    let bridge = app.state::<AppLockBridge<tauri::Wry>>();
    bridge
        .0
        .run_mobile_plugin_async::<serde_json::Value>("clearAll", serde_json::json!({}))
        .await
        .map(|_| ())
        .map_err(|e| e.to_string())
}

#[cfg(target_os = "android")]
pub async fn rewrap_pin(app: &AppHandle, new_pin: &str, secret: &[u8; 32]) -> Result<(), String> {
    use base64::Engine;
    let bridge = app.state::<AppLockBridge<tauri::Wry>>();
    bridge
        .0
        .run_mobile_plugin_async::<serde_json::Value>(
            "rewrapPin",
            serde_json::json!({
                "newPin": new_pin,
                "sessionSecretBase64": base64::engine::general_purpose::STANDARD.encode(secret),
            }),
        )
        .await
        .map(|_| ())
        .map_err(|e| e.to_string())
}

#[cfg(target_os = "android")]
pub async fn set_secure_flag(app: &AppHandle, enabled: bool) -> Result<(), String> {
    let bridge = app.state::<AppLockBridge<tauri::Wry>>();
    bridge
        .0
        .run_mobile_plugin_async::<serde_json::Value>(
            "setSecureFlag",
            serde_json::json!({ "enabled": enabled }),
        )
        .await
        .map(|_| ())
        .map_err(|e| e.to_string())
}
