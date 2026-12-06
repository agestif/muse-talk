//! store_crypto.rs, Enkripsi at-rest untuk `accounts.json` (Fase 0, fix a).
//!
//! Prinsip:
//! - Data Encryption Key (DEK) = kunci 32-byte acak, SATU per perangkat.
//! - DEK tidak pernah ditulis sebagai plaintext di disk.
//! - DEK dibungkus (wrapped) oleh kunci perangkat:
//!   - Desktop: kunci berasal dari OS keyring (keyring crate), lihat
//!     `sync_bundle.rs` / `platform.rs` untuk akses keyring.
//!   - Android: kunci dibungkus oleh AndroidKeyStore (AES/GCM, key alias
//!     `muse_talk_store_key`), lihat `StoreKeyManager.kt`.
//! - Format file terenkripsi: `{"v":1,"nonce":"<base64>","ciphertext":"<base64>"}`
//!   (JSON, agar mudah dibedakan dari plaintext saat migrasi).
//! - Algoritma: AES-256-GCM, nonce 12-byte acak per enkripsi.
//!
//! Wiring (PENDING, Fase 1): `save_store_atomic` tetap dipakai semua pemanggil
//! sampai alur DEK (plugin `getStoreDek`/`storeWrappedDek` + load path +
//! migrasi plaintext -> terenkripsi) selesai dan lolos CI. Fungsi
//! `save_store_atomic_encrypted` di `storage.rs` sudah tersedia untuk alur itu.

use aes_gcm::aead::{Aead, KeyInit, OsRng};
use aes_gcm::{Aes256Gcm, Nonce};
use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use rand::RngCore;
use serde::{Deserialize, Serialize};

/// Panjang DEK dalam byte (AES-256).
pub const DEK_LEN: usize = 32;
/// Panjang nonce GCM dalam byte.
pub const NONCE_LEN: usize = 12;

/// Envelope JSON untuk store terenkripsi.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EncryptedStoreFile {
  pub v: u32,
  pub nonce: String,
  pub ciphertext: String,
}

/// Hasilkan DEK baru (32 byte acak dari OS RNG).
pub fn generate_dek() -> [u8; DEK_LEN] {
  let mut dek = [0u8; DEK_LEN];
  OsRng.fill_bytes(&mut dek);
  dek
}

/// Enkripsi JSON store (plaintext) dengan DEK.
/// Mengembalikan envelope JSON (string) yang siap ditulis ke `accounts.json.enc`.
pub fn encrypt_store_json(dek: &[u8; DEK_LEN], plaintext_json: &[u8]) -> Result<String, String> {
  let cipher = Aes256Gcm::new_from_slice(dek).map_err(|e| format!("DEK tidak valid: {e}"))?;
  let mut nonce_bytes = [0u8; NONCE_LEN];
  OsRng.fill_bytes(&mut nonce_bytes);
  let nonce = Nonce::from_slice(&nonce_bytes);
  let ciphertext = cipher
    .encrypt(nonce, plaintext_json)
    .map_err(|e| format!("enkripsi store gagal: {e}"))?;
  let envelope = EncryptedStoreFile {
    v: 1,
    nonce: B64.encode(nonce_bytes),
    ciphertext: B64.encode(ciphertext),
  };
  serde_json::to_string_pretty(&envelope).map_err(|e| format!("serialisasi envelope gagal: {e}"))
}

/// Dekripsi envelope JSON (string) dengan DEK.
/// Mengembalikan JSON store plaintext (bytes).
pub fn decrypt_store_json(dek: &[u8; DEK_LEN], envelope_json: &str) -> Result<Vec<u8>, String> {
  let envelope: EncryptedStoreFile =
    serde_json::from_str(envelope_json).map_err(|e| format!("envelope store tidak valid: {e}"))?;
  if envelope.v != 1 {
    return Err(format!(
      "versi envelope store tidak didukung: {}",
      envelope.v
    ));
  }
  let nonce_bytes = B64
    .decode(&envelope.nonce)
    .map_err(|e| format!("nonce envelope tidak valid: {e}"))?;
  if nonce_bytes.len() != NONCE_LEN {
    return Err(format!(
      "panjang nonce salah: {} (harus {})",
      nonce_bytes.len(),
      NONCE_LEN
    ));
  }
  let ciphertext = B64
    .decode(&envelope.ciphertext)
    .map_err(|e| format!("ciphertext envelope tidak valid: {e}"))?;
  let cipher = Aes256Gcm::new_from_slice(dek).map_err(|e| format!("DEK tidak valid: {e}"))?;
  let nonce = Nonce::from_slice(&nonce_bytes);
  cipher
    .decrypt(nonce, ciphertext.as_ref())
    .map_err(|e| format!("dekripsi store gagal (DEK salah / data rusak): {e}"))
}
