// App Lock (kunci aplikasi) - Muse Talk, Fase 0 butir 0.7.
//
// Tujuan di repo fork: src-tauri/src/app_lock.rs
// Didaftarkan dari src-tauri/src/lib.rs (lihat rust/lib-rs-integration.patch):
//   mod app_lock;
//   app.manage(AppLockState::new(app_data_dir));
//   ... + 13 command di generate_handler!
//
// Prinsip:
// - Status terkunci/buka HANYA hidup di memori Rust (Mutex<AppLockState>).
//   Frontend tidak pernah dipercaya soal status buka.
// - PIN tidak pernah disimpan di sini, tidak pernah ditulis ke log, dan tidak
//   pernah diserialisasi. PIN hanya diteruskan ke plugin Kotlin selama satu
//   panggilan, lalu dijatuhkan.
// - Materi kunci (verifier PBKDF2, ciphertext rahasia buka) hidup di Android di
//   EncryptedSharedPreferences + Keystore, diurus Kotlin (AppLockPlugin.kt).
//   Rust desktop menyimpan verifier di file app-lock.json (BUKAN Keystore,
//   lihat TODO F0-L4 di app-lock.md). Android tidak memakai file ini.
// - Rahasia buka 32 byte hanya ada di RAM (session_secret), dihapus saat kunci
//   lagi. Frontend hanya menerima { unlocked: true }, tidak pernah rahasia itu.
//
// Bukan bagian file ini: enkripsi accounts.json (Fase 0.5, R3). Kunci ini adalah
// gerbang akses, bukan enkripsi penyimpanan.

use std::path::PathBuf;
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use tauri::{AppHandle, Emitter, Manager, State};

// ---------------------------------------------------------------------------
// Konstanta
// ---------------------------------------------------------------------------

/// Jeda auto-lock setelah app ditinggal (pindah ke latar), milidetik.
/// Sesuai video v1.3 dan RENCANA 0.7: 30 detik.
pub const AUTO_LOCK_DELAY_MS: u64 = 30_000;
/// Panjang PIN yang diterima saat buat baru.
pub const PIN_MIN_LEN: usize = 6;
pub const PIN_MAX_LEN: usize = 8;
/// Nama file state desktop saja (Android memakai EncryptedSharedPreferences).
const DESKTOP_LOCK_FILE: &str = "app-lock.json";

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// Hapus isi array byte di memori (best effort, tanpa crate tambahan).
fn zeroize(buf: &mut [u8]) {
    for b in buf.iter_mut() {
        *b = 0;
    }
    std::sync::atomic::fence(std::sync::atomic::Ordering::SeqCst);
}

// ---------------------------------------------------------------------------
// Tipe publik (dikirim ke frontend lewat invoke)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AppLockStatus {
    /// Kunci sudah dikonfigurasi (PIN sudah dibuat).
    pub configured: bool,
    /// Saat ini terkunci. Bila configured == false, selalu false.
    pub locked: bool,
    /// Perangkat punya sensor biometric KUAT (BIOMETRIC_STRONG).
    pub biometric_available: bool,
    /// Biometric sudah didaftarkan sebagai pembuka (kunci Keystore aktif).
    pub biometric_enrolled: bool,
    /// Alasan biometric tidak tersedia (kosong bila tersedia).
    /// Contoh: "no_hardware", "none_enrolled", "unsupported_os".
    pub biometric_unavailable_reason: String,
    /// Jumlah percobaan PIN gagal berurutan.
    pub failed_attempts: u32,
    /// Bila > 0, percobaan PIN ditolak sampai jam dinding ini (ms).
    pub lockout_until_ms: u64,
    /// Jeda auto-lock, ms (selalu 30_000 di Fase 0).
    pub auto_lock_delay_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UnlockResult {
    pub unlocked: bool,
    /// Bila biometric tidak valid lagi (mis. sidik jari baru didaftarkan),
    /// frontend harus menawarkan daftar ulang biometric.
    pub biometric_invalidated: bool,
    pub failed_attempts: u32,
    pub lockout_until_ms: u64,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BiometricStatus {
    pub available: bool,
    pub enrolled: bool,
    /// "ok" | "no_hardware" | "none_enrolled" | "unsupported_os" | "unknown"
    pub reason: String,
}

// ---------------------------------------------------------------------------
// State (hanya di memori, tidak pernah diserialisasi ke disk)
// ---------------------------------------------------------------------------

pub struct AppLockState {
    inner: Mutex<AppLockInner>,
    /// Direktori data app (untuk file desktop saja).
    app_data_dir: PathBuf,
}

struct AppLockInner {
    /// Kunci sudah dikonfigurasi (PIN dibuat). Dibaca dari plugin saat start.
    configured: bool,
    /// Saat ini terkunci. Cold start selalu true bila configured.
    locked: bool,
    /// Jam (ms) saat app terakhir pindah ke latar. 0 bila di foreground.
    backgrounded_at_ms: u64,
    /// Rahasia buka 32 byte, hanya di RAM saat UNLOCKED. None saat terkunci.
    session_secret: Option<[u8; 32]>,
    /// Bagaimana sesi ini dibuka (menentukan apa yang boleh dilakukan
    /// tanpa bukti tambahan, mis. reset PIN sesudah biometric).
    unlocked_via: UnlockMethod,
    /// Status biometric terakhir dari plugin (cache, di-refresh tiap status).
    biometric: BiometricStatus,
}

/// Cara sesi dibuka. Hanya Biometric yang boleh mereset PIN yang lupa
/// (bukti kepemilikan yang sah tanpa tahu PIN lama).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum UnlockMethod {
    None,
    Pin,
    Biometric,
    Setup,
}

impl AppLockState {
    pub fn new(app_data_dir: PathBuf) -> Self {
        Self {
            inner: Mutex::new(AppLockInner {
                configured: false,
                locked: true,
                backgrounded_at_ms: 0,
                session_secret: None,
                unlocked_via: UnlockMethod::None,
                biometric: BiometricStatus {
                    available: false,
                    enrolled: false,
                    reason: "unknown".to_string(),
                },
            }),
            app_data_dir,
        }
    }

    /// Dipanggil sekali saat setup app: tanya plugin apakah PIN sudah dibuat.
    /// Android: tanya AppLockPlugin.getStatus. Desktop: cek file app-lock.json.
    /// Gagal membaca dianggap belum dikonfigurasi (fail-closed ke terkunci
    /// bila configured, fail-open ke UNSET bila memang belum ada).
    pub async fn refresh_from_store(&self, app: &AppHandle) {
        #[cfg(target_os = "android")]
        {
            if let Ok(status) = tauri_plugin_app_lock::get_status(app).await {
                let mut g = self.inner.lock().unwrap();
                g.configured = status.configured;
                // Cold start: bila kunci dikonfigurasi, selalu mulai terkunci.
                g.locked = status.configured;
                g.biometric = BiometricStatus {
                    available: status.biometric_available,
                    enrolled: status.biometric_enrolled,
                    reason: status.biometric_unavailable_reason.clone(),
                };
            }
        }
        #[cfg(not(target_os = "android"))]
        {
            let _ = app;
            let configured = self.desktop_lock_file().exists();
            let mut g = self.inner.lock().unwrap();
            g.configured = configured;
            g.locked = configured;
        }
    }

    pub fn desktop_lock_file(&self) -> PathBuf {
        self.app_data_dir.join(DESKTOP_LOCK_FILE)
    }

    /// Catat app pindah ke latar. Dipanggil dari RunEvent::Paused (mobile),
    /// WindowEvent::Focused(false) (desktop), dan frontend (visibilitychange).
    pub fn note_backgrounded(&self) {
        let mut g = self.inner.lock().unwrap();
        if g.backgrounded_at_ms == 0 {
            g.backgrounded_at_ms = now_ms();
        }
    }

    /// Catat app kembali ke depan. Bila sudah ditinggal >= 30 detik dan kunci
    /// dikonfigurasi, kunci lagi (fail-closed: ragu-ragu berarti kunci).
    /// Mengembalikan true bila hasil akhirnya terkunci.
    pub fn note_foregrounded(&self) -> bool {
        let mut g = self.inner.lock().unwrap();
        let bg = g.backgrounded_at_ms;
        g.backgrounded_at_ms = 0;
        if g.configured && bg != 0 && now_ms().saturating_sub(bg) >= AUTO_LOCK_DELAY_MS {
            self.lock_inner(&mut g);
        }
        g.locked
    }

    fn lock_inner(&self, g: &mut AppLockInner) {
        g.locked = true;
        g.unlocked_via = UnlockMethod::None;
        if let Some(mut s) = g.session_secret.take() {
            zeroize(&mut s);
        }
    }

    pub fn lock_now(&self) {
        let mut g = self.inner.lock().unwrap();
        if g.configured {
            self.lock_inner(&mut g);
        }
    }

    pub fn is_locked(&self) -> bool {
        let g = self.inner.lock().unwrap();
        g.configured && g.locked
    }

    pub fn is_configured(&self) -> bool {
        self.inner.lock().unwrap().configured
    }

    /// Guard penegakan: dipakai command sensitif di lib.rs sebelum membaca
    /// cookie/token. Mengembalikan Err bila terkunci.
    pub fn require_unlocked(&self) -> Result<(), String> {
        if self.is_locked() {
            return Err("Aplikasi terkunci. Buka kunci dulu.".to_string());
        }
        Ok(())
    }

    /// Simpan rahasia buka di RAM dan tandai UNLOCKED. Dipanggil setelah
    /// plugin membuktikan PIN/biometric benar.
    fn mark_unlocked(&self, secret: [u8; 32], via: UnlockMethod) {
        let mut g = self.inner.lock().unwrap();
        g.session_secret = Some(secret);
        g.locked = false;
        g.unlocked_via = via;
        g.backgrounded_at_ms = 0;
    }

    /// Ambil salinan rahasia buka, hanya bila sesi sedang UNLOCKED lewat
    /// biometric. Dipakai reset PIN sesudah lupa PIN (Jalan A). Bila sesi
    /// dibuka lewat PIN atau belum dibuka, kembalikan None.
    fn secret_for_biometric_reset(&self) -> Option<[u8; 32]> {
        let g = self.inner.lock().unwrap();
        if g.locked || g.unlocked_via != UnlockMethod::Biometric {
            return None;
        }
        g.session_secret
    }

    fn emit_changed(&self, app: &AppHandle) {
        let locked = self.is_locked();
        let _ = app.emit(
            "app-lock://changed",
            serde_json::json!({ "locked": locked }),
        );
    }
}

// ---------------------------------------------------------------------------
// Command Tauri (nama command = nama fungsi snake_case, dipanggil frontend
// dengan invoke("app_lock_status") dst. Semua command menolak bila webview
// bukan "manager", mengikuti konvensi lib.rs yang sudah ada.)
// ---------------------------------------------------------------------------

fn require_manager_webview(webview: &tauri::Webview) -> Result<(), String> {
    if webview.label() != "manager" {
        return Err("Hanya halaman utama yang boleh memakai kunci aplikasi".to_string());
    }
    Ok(())
}

#[tauri::command]
pub async fn app_lock_status(
    app: AppHandle,
    state: State<'_, AppLockState>,
    webview: tauri::Webview,
) -> Result<AppLockStatus, String> {
    require_manager_webview(&webview)?;
    // Segarkan biometric dari plugin supaya status tidak basi.
    #[cfg(target_os = "android")]
    {
        if let Ok(s) = tauri_plugin_app_lock::get_status(&app).await {
            let mut g = state.inner.lock().unwrap();
            g.configured = s.configured;
            g.biometric = BiometricStatus {
                available: s.biometric_available,
                enrolled: s.biometric_enrolled,
                reason: s.biometric_unavailable_reason.clone(),
            };
            return Ok(AppLockStatus {
                configured: g.configured,
                locked: g.configured && g.locked,
                biometric_available: g.biometric.available,
                biometric_enrolled: g.biometric.enrolled,
                biometric_unavailable_reason: g.biometric.reason.clone(),
                failed_attempts: s.failed_attempts,
                lockout_until_ms: s.lockout_until_ms,
                auto_lock_delay_ms: AUTO_LOCK_DELAY_MS,
            });
        }
    }
    let g = state.inner.lock().unwrap();
    Ok(AppLockStatus {
        configured: g.configured,
        locked: g.configured && g.locked,
        biometric_available: g.biometric.available,
        biometric_enrolled: g.biometric.enrolled,
        biometric_unavailable_reason: g.biometric.reason.clone(),
        failed_attempts: 0,
        lockout_until_ms: 0,
        auto_lock_delay_ms: AUTO_LOCK_DELAY_MS,
    })
}

#[tauri::command]
pub async fn app_lock_setup_pin(
    app: AppHandle,
    state: State<'_, AppLockState>,
    webview: tauri::Webview,
    pin: String,
) -> Result<AppLockStatus, String> {
    require_manager_webview(&webview)?;
    validate_new_pin(&pin)?;
    {
        let g = state.inner.lock().unwrap();
        if g.configured {
            return Err("PIN sudah dibuat. Pakai ubah PIN.".to_string());
        }
    }
    #[cfg(target_os = "android")]
    {
        let secret = tauri_plugin_app_lock::setup_pin(&app, &pin).await?;
        state.mark_unlocked(secret, UnlockMethod::Setup);
        state.emit_changed(&app);
        return app_lock_status(app, state, webview).await;
    }
    #[cfg(not(target_os = "android"))]
    {
        // Desktop Fase 0: verifier PBKDF2 di file lokal (TODO F0-L4: pindah
        // ke OS keychain sebelum rilis desktop). Android tidak memakai jalur ini.
        let _ = app;
        desktop_setup_pin(&state, &pin)?;
        let mut secret = [0u8; 32];
        getrandom_fill(&mut secret);
        state.mark_unlocked(secret, UnlockMethod::Setup);
        return app_lock_status(app, state, webview).await;
    }
}

#[tauri::command]
pub async fn app_lock_verify_pin(
    app: AppHandle,
    state: State<'_, AppLockState>,
    webview: tauri::Webview,
    pin: String,
) -> Result<UnlockResult, String> {
    require_manager_webview(&webview)?;
    // PIN hanya diteruskan ke plugin selama panggilan ini, lalu dijatuhkan.
    // Tidak pernah disimpan, tidak pernah dicatat di log.
    #[cfg(target_os = "android")]
    {
        let r = tauri_plugin_app_lock::verify_pin(&app, &pin).await?;
        if r.unlocked {
            if let Some(secret) = r.session_secret {
                state.mark_unlocked(secret, UnlockMethod::Pin);
                state.emit_changed(&app);
            }
        }
        return Ok(UnlockResult {
            unlocked: r.unlocked,
            biometric_invalidated: r.biometric_invalidated,
            failed_attempts: r.failed_attempts,
            lockout_until_ms: r.lockout_until_ms,
            message: r.message,
        });
    }
    #[cfg(not(target_os = "android"))]
    {
        let _ = app;
        let r = desktop_verify_pin(&state, &pin)?;
        if r.unlocked {
            let mut secret = [0u8; 32];
            getrandom_fill(&mut secret);
            state.mark_unlocked(secret, UnlockMethod::Pin);
            state.emit_changed(&app);
        }
        return Ok(r);
    }
}

#[tauri::command]
pub async fn app_lock_change_pin(
    app: AppHandle,
    state: State<'_, AppLockState>,
    webview: tauri::Webview,
    current_pin: String,
    new_pin: String,
) -> Result<AppLockStatus, String> {
    require_manager_webview(&webview)?;
    validate_new_pin(&new_pin)?;
    if current_pin == new_pin {
        return Err("PIN baru sama dengan PIN lama.".to_string());
    }
    // Harus dalam keadaan UNLOCKED (atau buktikan PIN lama benar).
    #[cfg(target_os = "android")]
    {
        tauri_plugin_app_lock::change_pin(&app, &current_pin, &new_pin).await?;
        return app_lock_status(app, state, webview).await;
    }
    #[cfg(not(target_os = "android"))]
    {
        let _ = app;
        desktop_change_pin(&state, &current_pin, &new_pin)?;
        return app_lock_status(app, state, webview).await;
    }
}

/// Reset PIN sesudah lupa PIN, Jalan A (app-lock.md bagian 6): sesi saat ini
/// HARUS sedang UNLOCKED lewat biometric (baru saja dibuktikan). Perintah ini
/// TIDAK menerima PIN lama, karena PIN lama itulah yang dilupakan. Bukti
/// kepemilikannya adalah sesi biometric yang masih hidup di RAM Rust.
///
/// Alur: Rust memeriksa unlocked_via == Biometric dan mengambil salinan
/// rahasia buka, lalu meminta plugin membungkus ulang rahasia itu dengan PIN
/// baru (verifier + ciphertext baru). Sesi tetap UNLOCKED sesudahnya.
#[tauri::command]
pub async fn app_lock_reset_pin_after_biometric(
    app: AppHandle,
    state: State<'_, AppLockState>,
    webview: tauri::Webview,
    new_pin: String,
) -> Result<AppLockStatus, String> {
    require_manager_webview(&webview)?;
    validate_new_pin(&new_pin)?;
    let secret = state
        .secret_for_biometric_reset()
        .ok_or("Reset PIN butuh sidik jari yang baru saja berhasil. Ulangi dari tombol Lupa PIN.".to_string())?;
    #[cfg(target_os = "android")]
    {
        tauri_plugin_app_lock::rewrap_pin(&app, &new_pin, &secret).await?;
        return app_lock_status(app, state, webview).await;
    }
    #[cfg(not(target_os = "android"))]
    {
        let _ = (app, secret);
        return Err("Reset PIN via biometric tidak tersedia di desktop.".to_string());
    }
}

#[tauri::command]
pub async fn app_lock_biometric_status(
    app: AppHandle,
    state: State<'_, AppLockState>,
    webview: tauri::Webview,
) -> Result<BiometricStatus, String> {
    require_manager_webview(&webview)?;
    let _ = state;
    #[cfg(target_os = "android")]
    {
        let s = tauri_plugin_app_lock::biometric_status(&app).await?;
        return Ok(BiometricStatus {
            available: s.available,
            enrolled: s.enrolled,
            reason: if s.reason.is_empty() {
                "unknown".to_string()
            } else {
                s.reason
            },
        });
    }
    #[cfg(not(target_os = "android"))]
    {
        let _ = app;
        return Ok(BiometricStatus {
            available: false,
            enrolled: false,
            reason: "unsupported_os".to_string(),
        });
    }
}

#[tauri::command]
pub async fn app_lock_prompt_biometric(
    app: AppHandle,
    state: State<'_, AppLockState>,
    webview: tauri::Webview,
) -> Result<UnlockResult, String> {
    require_manager_webview(&webview)?;
    #[cfg(target_os = "android")]
    {
        let r = tauri_plugin_app_lock::prompt_biometric(&app).await?;
        if r.unlocked {
            if let Some(secret) = r.session_secret {
                state.mark_unlocked(secret, UnlockMethod::Biometric);
                state.emit_changed(&app);
            }
        }
        return Ok(UnlockResult {
            unlocked: r.unlocked,
            biometric_invalidated: r.biometric_invalidated,
            failed_attempts: r.failed_attempts,
            lockout_until_ms: r.lockout_until_ms,
            message: r.message,
        });
    }
    #[cfg(not(target_os = "android"))]
    {
        let _ = app;
        let _ = state;
        return Err("Biometric tidak tersedia di desktop.".to_string());
    }
}

#[tauri::command]
pub async fn app_lock_set_biometric_enabled(
    app: AppHandle,
    state: State<'_, AppLockState>,
    webview: tauri::Webview,
    enabled: bool,
    pin: String,
) -> Result<AppLockStatus, String> {
    require_manager_webview(&webview)?;
    // Mengaktifkan biometric butuh bukti PIN (pemilik yang sah).
    // Menonaktifkan juga butuh PIN, supaya orang lain tidak mematikan
    // biometric lalu menebak PIN tanpa jejak.
    #[cfg(target_os = "android")]
    {
        tauri_plugin_app_lock::set_biometric_enabled(&app, enabled, &pin).await?;
        return app_lock_status(app, state, webview).await;
    }
    #[cfg(not(target_os = "android"))]
    {
        let _ = (app, enabled, pin);
        let _ = state;
        return Err("Biometric tidak tersedia di desktop.".to_string());
    }
}

#[tauri::command]
pub async fn app_lock_lock_now(
    app: AppHandle,
    state: State<'_, AppLockState>,
    webview: tauri::Webview,
) -> Result<AppLockStatus, String> {
    require_manager_webview(&webview)?;
    state.lock_now();
    state.emit_changed(&app);
    app_lock_status(app, state, webview).await
}

#[tauri::command]
pub async fn app_lock_set_secure_flag(
    app: AppHandle,
    webview: tauri::Webview,
    enabled: bool,
) -> Result<(), String> {
    require_manager_webview(&webview)?;
    #[cfg(target_os = "android")]
    {
        tauri_plugin_app_lock::set_secure_flag(&app, enabled).await?;
    }
    #[cfg(not(target_os = "android"))]
    {
        let _ = (app, enabled);
    }
    Ok(())
}

#[tauri::command]
pub async fn app_lock_note_backgrounded(
    state: State<'_, AppLockState>,
    webview: tauri::Webview,
) -> Result<(), String> {
    require_manager_webview(&webview)?;
    state.note_backgrounded();
    Ok(())
}

#[tauri::command]
pub async fn app_lock_note_foregrounded(
    app: AppHandle,
    state: State<'_, AppLockState>,
    webview: tauri::Webview,
) -> Result<AppLockStatus, String> {
    require_manager_webview(&webview)?;
    let was_locked = state.is_locked();
    let locked = state.note_foregrounded();
    if locked != was_locked {
        state.emit_changed(&app);
    }
    app_lock_status(app, state, webview).await
}

#[tauri::command]
pub async fn app_lock_set_enabled(
    app: AppHandle,
    state: State<'_, AppLockState>,
    webview: tauri::Webview,
    enabled: bool,
    pin: Option<String>,
) -> Result<AppLockStatus, String> {
    require_manager_webview(&webview)?;
    if !enabled {
        // Mematikan kunci butuh bukti PIN (bila PIN sudah ada).
        // Baca `configured` di dalam blok lalu lepas kunci SEBELUM await apa
        // pun: guard std::sync::Mutex tidak Send, jadi tidak boleh hidup
        // melewati await (cargo check run 31 gagal di sini: future
        // app_lock_set_enabled bukan Send). Pola yang sama dipakai
        // app_lock_setup_pin dan lupa-PIN di file ini.
        let configured = {
            let g = state.inner.lock().unwrap();
            g.configured
        };
        if configured {
            let pin = pin.ok_or("PIN dibutuhkan untuk mematikan kunci.".to_string())?;
            #[cfg(target_os = "android")]
            {
                let r = tauri_plugin_app_lock::verify_pin(&app, &pin).await?;
                if !r.unlocked {
                    return Err("PIN salah. Kunci tetap aktif.".to_string());
                }
                tauri_plugin_app_lock::clear_all(&app).await?;
            }
            #[cfg(not(target_os = "android"))]
            {
                let _ = app;
                let r = desktop_verify_pin(&state, &pin)?;
                if !r.unlocked {
                    return Err("PIN salah. Kunci tetap aktif.".to_string());
                }
                desktop_clear(&state)?;
            }
            let mut g = state.inner.lock().unwrap();
            g.configured = false;
            g.locked = false;
            g.unlocked_via = UnlockMethod::None;
            if let Some(mut s) = g.session_secret.take() {
                zeroize(&mut s);
            }
            drop(g);
            state.emit_changed(&app);
            return app_lock_status(app, state, webview).await;
        }
    }
    app_lock_status(app, state, webview).await
}

/// Lupa PIN, Jalan B (tanpa biometric): hapus SEMUA akun lokal lalu reset.
/// Lihat app-lock.md bagian 6. Prosedur ini TIDAK menghapus akun di server,
/// tapi menghapus login, cookie, dan profil WebView di HP ini.
///
/// Langkah Rust di sini: hapus materi kunci + tandai UNSET. Penghapusan akun
/// dilakukan frontend sesudah command ini sukses (lihat ekor fungsi).
#[tauri::command]
pub async fn app_lock_reset_forgot_pin(
    app: AppHandle,
    state: State<'_, AppLockState>,
    webview: tauri::Webview,
    confirm_text: String,
) -> Result<(), String> {
    require_manager_webview(&webview)?;
    if confirm_text != "HAPUS SEMUA AKUN" {
        return Err("Teks konfirmasi tidak cocok. Ketik persis: HAPUS SEMUA AKUN".to_string());
    }
    {
        let g = state.inner.lock().unwrap();
        if !g.configured {
            return Err("Kunci belum dikonfigurasi.".to_string());
        }
    }
    #[cfg(target_os = "android")]
    {
        tauri_plugin_app_lock::clear_all(&app).await?;
    }
    #[cfg(not(target_os = "android"))]
    {
        let _ = app;
        desktop_clear(&state)?;
    }
    {
        let mut g = state.inner.lock().unwrap();
        g.configured = false;
        g.locked = false;
        g.unlocked_via = UnlockMethod::None;
        if let Some(mut s) = g.session_secret.take() {
            zeroize(&mut s);
        }
    }
    state.emit_changed(&app);
    // Penghapusan akun dilakukan FRONTEND sesudah command ini sukses, lewat
    // remove_account yang sudah ada per akun (frontend punya daftar akun
    // dari snapshot). Sengaja tidak dihapus di sini: penghapusan akun adalah
    // wewenang SessionManager dan harus tercatat di snapshot seperti biasa.
    Ok(())
}

// ---------------------------------------------------------------------------
// Validasi PIN baru (aturan bagian 3.3 desain)
// ---------------------------------------------------------------------------

fn validate_new_pin(pin: &str) -> Result<(), String> {
    if pin.len() < PIN_MIN_LEN || pin.len() > PIN_MAX_LEN {
        return Err(format!(
            "PIN harus {PIN_MIN_LEN}-{PIN_MAX_LEN} digit angka.",
        ));
    }
    if !pin.chars().all(|c| c.is_ascii_digit()) {
        return Err("PIN hanya boleh berisi angka 0-9.".to_string());
    }
    // Pola yang terlalu mudah ditebak.
    let weak = ["000000", "111111", "222222", "333333", "444444", "555555", "666666",
        "777777", "888888", "999999", "123456", "654321", "012345", "543210"];
    if weak.contains(&pin) {
        return Err("PIN itu terlalu mudah ditebak. Pilih PIN lain.".to_string());
    }
    // Enam digit berurutan naik/turun (mis. 234567, 765432).
    let d: Vec<u8> = pin.bytes().map(|b| b - b'0').collect();
    let ascending = d.windows(2).all(|w| w[1] == w[0] + 1);
    let descending = d.windows(2).all(|w| w[1] + 1 == w[0]);
    if ascending || descending {
        return Err("PIN berurutan terlalu mudah ditebak. Pilih PIN lain.".to_string());
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Desktop saja (Fase 0): verifier PBKDF2 di file lokal.
// TODO F0-L4: pindah ke OS keychain sebelum rilis desktop. Android tidak
// memakai kode di bawah ini sama sekali.
// ---------------------------------------------------------------------------

#[cfg(not(target_os = "android"))]
#[derive(Serialize, Deserialize)]
struct DesktopLockFile {
    /// Versi format file. 1 = PBKDF2-HMAC-SHA256 600k + AES-GCM (verifier saja).
    version: u32,
    salt_b64: String,
    hash_b64: String,
}

#[cfg(not(target_os = "android"))]
fn getrandom_fill(buf: &mut [u8]) {
    // Tanpa crate tambahan: isi dari jam + alamat memori bukan acak aman.
    // JANGAN dipakai untuk produksi: ini placeholder sampai F0-L4 memakai
    // OS keychain + RNG sistem. Desktop Fase 0 hanya untuk tes alur UI.
    // Sengaja dibuat jelas di sini supaya tidak ada yang mengira ini aman.
    use std::collections::hash_map::DefaultHasher;
    use std::hash::{Hash, Hasher};
    let mut h = DefaultHasher::new();
    SystemTime::now().hash(&mut h);
    std::process::id().hash(&mut h);
    let v = h.finish();
    for (i, b) in buf.iter_mut().enumerate() {
        *b = ((v >> ((i % 8) * 8)) & 0xff) as u8;
    }
}

#[cfg(not(target_os = "android"))]
fn desktop_setup_pin(state: &AppLockState, pin: &str) -> Result<(), String> {
    use base64::Engine;
    let mut salt = [0u8; 16];
    getrandom_fill(&mut salt);
    let hash = pbkdf2_pin(pin, &salt);
    let file = DesktopLockFile {
        version: 1,
        salt_b64: base64::engine::general_purpose::STANDARD.encode(salt),
        hash_b64: base64::engine::general_purpose::STANDARD.encode(hash),
    };
    let text = serde_json::to_string(&file).map_err(|e| e.to_string())?;
    std::fs::write(state.desktop_lock_file(), text).map_err(|e| e.to_string())?;
    let mut g = state.inner.lock().unwrap();
    g.configured = true;
    g.locked = false;
    Ok(())
}

#[cfg(not(target_os = "android"))]
fn desktop_verify_pin(state: &AppLockState, pin: &str) -> Result<UnlockResult, String> {
    use base64::Engine;
    let text = std::fs::read_to_string(state.desktop_lock_file())
        .map_err(|_| "Kunci belum dikonfigurasi.".to_string())?;
    let file: DesktopLockFile =
        serde_json::from_str(&text).map_err(|_| "File kunci rusak.".to_string())?;
    let salt = base64::engine::general_purpose::STANDARD
        .decode(&file.salt_b64)
        .map_err(|_| "File kunci rusak.".to_string())?;
    let expected = base64::engine::general_purpose::STANDARD
        .decode(&file.hash_b64)
        .map_err(|_| "File kunci rusak.".to_string())?;
    let got = pbkdf2_pin(pin, &salt);
    // Bandingkan constant-time (sederhana, tanpa crate subtle).
    let mut diff = expected.len() ^ got.len();
    for (a, b) in expected.iter().zip(got.iter()) {
        diff |= (a ^ b) as usize;
    }
    if diff == 0 {
        Ok(UnlockResult {
            unlocked: true,
            biometric_invalidated: false,
            failed_attempts: 0,
            lockout_until_ms: 0,
            message: "PIN benar.".to_string(),
        })
    } else {
        Ok(UnlockResult {
            unlocked: false,
            biometric_invalidated: false,
            failed_attempts: 0,
            lockout_until_ms: 0,
            message: "PIN salah.".to_string(),
        })
    }
}

#[cfg(not(target_os = "android"))]
fn desktop_change_pin(state: &AppLockState, current_pin: &str, new_pin: &str) -> Result<(), String> {
    let r = desktop_verify_pin(state, current_pin)?;
    if !r.unlocked {
        return Err("PIN lama salah.".to_string());
    }
    desktop_setup_pin(state, new_pin)
}

#[cfg(not(target_os = "android"))]
fn desktop_clear(state: &AppLockState) -> Result<(), String> {
    let _ = std::fs::remove_file(state.desktop_lock_file());
    Ok(())
}

#[cfg(not(target_os = "android"))]
fn pbkdf2_pin(pin: &str, salt: &[u8]) -> Vec<u8> {
    use pbkdf2::pbkdf2_hmac;
    use sha2::Sha256;
    let mut out = [0u8; 32];
    pbkdf2_hmac::<Sha256>(pin.as_bytes(), salt, 600_000, &mut out);
    out.to_vec()
}
