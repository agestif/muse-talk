// Kunci aplikasi (App Lock) - frontend, Muse Talk, Fase 0 butir 0.7.
//
// Tujuan di repo fork: src/app-lock.ts (diimpor src/main.ts) + src/app-lock.css
// Pola yang diikuti: src/main.ts memakai invoke("@tauri-apps/api/core"),
// t() dari ./i18n, dan tipe dari ./types. Overlay dipasang di atas seluruh UI
// (position fixed, z-index di atas segalanya, lihat app-lock.css).
//
// Prinsip:
// - Frontend TIDAK PERNAH dipercaya soal status buka. Setiap tampil/sembunyi
//   overlay didahului invoke("app_lock_status") atau event "app-lock://changed"
//   dari Rust. Frontend hanya merender.
// - PIN hanya dikirim lewat invoke (IPC lokal di dalam app). PIN tidak pernah
//   disimpan di localStorage, tidak pernah ditulis ke console, dan field
//   input memakai type="password" + autocomplete="off".
// - Rahasia buka TIDAK PERNAH sampai ke frontend: command verify mengembalikan
//   { unlocked: true } saja (rahasia tinggal di RAM Rust).

import { invoke } from "@tauri-apps/api/core";
import { listen } from "@tauri-apps/api/event";
import { t } from "./i18n";
import type {
  AccountKey,
  AppLockStatus,
  AppLockUnlockResult,
  ManagerSnapshot,
} from "./types";

export const APP_LOCK_OVERLAY_ID = "app-lock-overlay";
export const APP_LOCK_CONFIRM_TEXT = "HAPUS SEMUA AKUN";

type GetAccounts = () => AccountKey[];

let overlayEl: HTMLElement | null = null;
let pinBuffer = "";
let lockoutTimer: number | null = null;
let holdTimer: number | null = null;
let getAccounts: GetAccounts = () => [];
let currentStatus: AppLockStatus | null = null;
let biometricPromptInFlight = false;

// ---------------------------------------------------------------------------
// Init: dipanggil dari bootstrap() di main.ts, SETELAH snapshot pertama ada.
// ---------------------------------------------------------------------------

export async function initAppLock(
  snapshot: ManagerSnapshot,
  accountsFn: GetAccounts,
): Promise<void> {
  getAccounts = accountsFn;
  let status: AppLockStatus;
  try {
    status = await invoke<AppLockStatus>("app_lock_status");
  } catch {
    // Bila command belum terdaftar (patch belum dipasang), kunci diam saja
    // dan JANGAN memblokir app. Ini fail-open sementara selama Fase 0;
    // build debug pertama harus membuktikan command terdaftar (TODO F0-L1).
    return;
  }
  currentStatus = status;

  // Hook latar/depan. main.ts SUDAH punya handler visibilitychange/blur/focus
  // sendiri (sekitar baris 15358-15410); handler di sini HANYA mengurus kunci
  // dan tidak menyentuh logika lain, supaya tidak bentrok.
  document.addEventListener("visibilitychange", () => {
    if (document.visibilityState === "hidden") {
      void invoke("app_lock_note_backgrounded").catch(() => {});
    } else if (document.visibilityState === "visible") {
      void refreshLockState();
    }
  });
  window.addEventListener("blur", () => {
    void invoke("app_lock_note_backgrounded").catch(() => {});
  });
  window.addEventListener("focus", () => {
    void refreshLockState();
  });

  // Event dari Rust bila status berubah (mis. lock_now dari Pengaturan).
  await listen<{ locked: boolean }>("app-lock://changed", () => {
    void refreshLockState();
  });

  if (status.configured && status.locked) {
    showLockOverlay(status);
  } else if (status.configured && status.biometricEnrolled) {
    // Cold start selalu terkunci (Rust), jadi cabang ini hanya untuk jaga-jaga.
    showLockOverlay(status);
  }
  void snapshot;
}

export async function refreshLockState(): Promise<void> {
  let status: AppLockStatus;
  try {
    status = await invoke<AppLockStatus>("app_lock_note_foregrounded");
  } catch {
    try {
      status = await invoke<AppLockStatus>("app_lock_status");
    } catch {
      return;
    }
  }
  currentStatus = status;
  if (status.configured && status.locked) {
    showLockOverlay(status);
  } else {
    hideLockOverlay();
  }
}

// ---------------------------------------------------------------------------
// Overlay kunci
// ---------------------------------------------------------------------------

function ensureOverlay(): HTMLElement {
  if (overlayEl && document.body.contains(overlayEl)) return overlayEl;
  const el = document.createElement("div");
  el.id = APP_LOCK_OVERLAY_ID;
  el.className = "app-lock-overlay";
  el.setAttribute("role", "dialog");
  el.setAttribute("aria-label", t("Kunci aplikasi"));
  document.body.appendChild(el);
  overlayEl = el;
  return el;
}

export function showLockOverlay(status: AppLockStatus): void {
  const el = ensureOverlay();
  pinBuffer = "";
  // FLAG_SECURE: thumbnail recent-apps gelap selama overlay tampil.
  void invoke("app_lock_set_secure_flag", { enabled: true }).catch(() => {});
  renderLockScreen(el, status, "pin");
  el.classList.add("visible");
}

export function hideLockOverlay(): void {
  if (lockoutTimer !== null) {
    window.clearInterval(lockoutTimer);
    lockoutTimer = null;
  }
  void invoke("app_lock_set_secure_flag", { enabled: false }).catch(() => {});
  overlayEl?.classList.remove("visible");
  pinBuffer = "";
}

type LockView = "pin" | "forgot" | "forgot-wipe" | "setup-new-pin";

function renderLockScreen(
  el: HTMLElement,
  status: AppLockStatus,
  view: LockView,
  message?: string,
): void {
  const lockoutLeft = Math.max(
    0,
    Math.ceil((status.lockoutUntilMs - Date.now()) / 1000),
  );
  const dots = [0, 1, 2, 3, 4, 5]
    .map(
      (i) =>
        `<span class="app-lock-dot${i < pinBuffer.length ? " filled" : ""}"></span>`,
    )
    .join("");

  if (view === "forgot") {
    el.innerHTML = `
      <div class="app-lock-card">
        <div class="app-lock-logo">Muse Talk</div>
        <h2 class="app-lock-title">${t("Lupa PIN")}</h2>
        <p class="app-lock-text">${t("PIN tidak pernah disimpan di HP dalam bentuk yang bisa dibaca. Bila lupa PIN dan tidak ada sidik jari, satu-satunya jalan adalah hapus semua akun lalu login ulang.")}</p>
        ${
          status.biometricEnrolled
            ? `<button class="app-lock-primary" data-lock-action="forgot-bio" type="button">${t("Buka dengan sidik jari untuk reset PIN")}</button>`
            : ""
        }
        <button class="app-lock-danger-link" data-lock-action="forgot-wipe" type="button">${t("Saya tidak punya sidik jari")}</button>
        <button class="app-lock-link" data-lock-action="back-pin" type="button">${t("Kembali")}</button>
      </div>`;
  } else if (view === "forgot-wipe") {
    el.innerHTML = `
      <div class="app-lock-card">
        <div class="app-lock-logo">Muse Talk</div>
        <h2 class="app-lock-title">${t("Menghapus semua akun")}</h2>
        <p class="app-lock-text">${t("Ini akan MENGHAPUS SEMUA AKUN MUSE dari HP ini (login, cookie, profil, grup). Akun kamu di server tidak ikut terhapus, tapi kamu harus login ulang semua akun secara manual.")}</p>
        <input class="app-lock-input" id="app-lock-wipe-confirm" type="text"
          placeholder="${t("Ketik HAPUS SEMUA AKUN untuk lanjut")}" autocomplete="off" />
        <button class="app-lock-danger" id="app-lock-wipe-btn" type="button">${t("Hapus semua dan mulai ulang")}</button>
        <p class="app-lock-hint">${t("Tahan 3 detik untuk menghapus")}</p>
        <button class="app-lock-link" data-lock-action="back-pin" type="button">${t("Kembali")}</button>
        <p class="app-lock-error" id="app-lock-wipe-error"></p>
      </div>`;
    bindWipeFlow(el);
  } else if (view === "setup-new-pin") {
    el.innerHTML = `
      <div class="app-lock-card">
        <div class="app-lock-logo">Muse Talk</div>
        <h2 class="app-lock-title">${t("Buat PIN 6 digit")}</h2>
        <p class="app-lock-text">${t("Sidik jari cocok. Buat PIN baru.")}</p>
        <div class="app-lock-dots">${dots}</div>
        <div class="app-lock-pad">
          ${["1", "2", "3", "4", "5", "6", "7", "8", "9", "", "0", "del"]
            .map((k) =>
              k === ""
                ? `<span></span>`
                : `<button class="app-lock-key" data-lock-key="${k}" type="button">${k === "del" ? "⌫" : k}</button>`,
            )
            .join("")}
        </div>
        <p class="app-lock-error" id="app-lock-error">${message ? escapeHtml(message) : ""}</p>
        <button class="app-lock-link" data-lock-action="back-pin" type="button">${t("Kembali")}</button>
      </div>`;
    bindPad(el, status, "setup-new-pin");
    return;
  } else {
    const bioBtn =
      status.biometricEnrolled && !biometricPromptInFlight
        ? `<button class="app-lock-bio" data-lock-action="bio" type="button">${t("atau buka dengan sidik jari")}</button>`
        : "";
    const attemptsLeft = Math.max(0, 5 - status.failedAttempts);
    const hint =
      lockoutLeft > 0
        ? t("Coba lagi dalam {0} detik", String(lockoutLeft))
        : status.failedAttempts > 0
          ? `${t("PIN salah, coba lagi")} (${t("sisa {0} kali", String(attemptsLeft))})`
          : "";
    el.innerHTML = `
      <div class="app-lock-card">
        <div class="app-lock-logo">Muse Talk</div>
        <h2 class="app-lock-title">${t("Masukkan PIN untuk membuka")}</h2>
        <div class="app-lock-dots">${dots}</div>
        <div class="app-lock-pad">
          ${["1", "2", "3", "4", "5", "6", "7", "8", "9", "", "0", "del"]
            .map((k) =>
              k === ""
                ? `<span></span>`
                : `<button class="app-lock-key" data-lock-key="${k}" type="button" ${lockoutLeft > 0 ? "disabled" : ""}>${k === "del" ? "⌫" : k}</button>`,
            )
            .join("")}
        </div>
        ${bioBtn}
        <p class="app-lock-error" id="app-lock-error">${message ? escapeHtml(message) : escapeHtml(hint)}</p>
        <button class="app-lock-link" data-lock-action="forgot" type="button">${t("Lupa PIN")}</button>
      </div>`;
    bindPad(el, status, "pin");
    if (lockoutLeft > 0) startLockoutCountdown(el, status);
  }

  el.querySelectorAll<HTMLElement>("[data-lock-action]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const action = btn.dataset.lockAction;
      const st = currentStatus ?? status;
      if (action === "bio") void promptBiometric(el, st);
      else if (action === "forgot") renderLockScreen(el, st, "forgot");
      else if (action === "forgot-wipe") renderLockScreen(el, st, "forgot-wipe");
      else if (action === "forgot-bio") void forgotViaBiometric(el, st);
      else if (action === "back-pin") {
        pinBuffer = "";
        renderLockScreen(el, st, "pin");
      }
    });
  });
}

function escapeHtml(s: string): string {
  return s
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

function bindPad(
  el: HTMLElement,
  status: AppLockStatus,
  mode: "pin" | "setup-new-pin",
): void {
  // Satu kali ketik PIN baru + konfirmasi: simpan percobaan pertama di memori
  // lokal fungsi ini saja, tidak di localStorage, dan hapus setelah selesai.
  let firstPin: string | null = null;
  el.querySelectorAll<HTMLElement>("[data-lock-key]").forEach((key) => {
    key.addEventListener("click", () => {
      const k = key.dataset.lockKey ?? "";
      if (k === "del") {
        pinBuffer = pinBuffer.slice(0, -1);
      } else if (pinBuffer.length < 8) {
        pinBuffer += k;
      }
      renderLockScreen(el, currentStatus ?? status, mode);
      if (pinBuffer.length === 6 || pinBuffer.length === 8) {
        const pin = pinBuffer;
        pinBuffer = "";
        if (mode === "pin") {
          void submitPin(el, pin);
        } else {
          // Alur buat PIN baru (sesudah lupa PIN via biometric): dua kali ketik.
          if (firstPin === null) {
            firstPin = pin;
            renderLockScreen(el, currentStatus ?? status, "setup-new-pin", t("Ketik lagi PIN baru"));
          } else if (firstPin === pin) {
            void setupNewPinAfterForgot(el, pin);
            firstPin = null;
          } else {
            firstPin = null;
            renderLockScreen(el, currentStatus ?? status, "setup-new-pin", t("PIN tidak cocok, ketik lagi"));
          }
        }
      } else if (pinBuffer.length > 6 && pinBuffer.length < 8) {
        // PIN 7-8 digit: tunggu sampai 8 digit atau pengguna menekan hapus.
        // Tidak ada aksi otomatis di sini.
      }
    });
  });
}

async function submitPin(el: HTMLElement, pin: string): Promise<void> {
  let result: AppLockUnlockResult;
  try {
    result = await invoke<AppLockUnlockResult>("app_lock_verify_pin", { pin });
  } catch (e) {
    renderLockScreen(el, currentStatus ?? ({} as AppLockStatus), "pin", String(e));
    return;
  }
  if (result.unlocked) {
    hideLockOverlay();
    await refreshLockState();
    return;
  }
  if (result.biometricInvalidated) {
    renderLockScreen(
      el,
      currentStatus ?? ({} as AppLockStatus),
      "pin",
      t("Sidik jari baru terdaftar di HP. Kunci sidik jari dimatikan, silakan masukkan PIN lalu aktifkan lagi."),
    );
    return;
  }
  const st: AppLockStatus = {
    ...(currentStatus as AppLockStatus),
    failedAttempts: result.failedAttempts,
    lockoutUntilMs: result.lockoutUntilMs,
    locked: true,
  };
  currentStatus = st;
  renderLockScreen(el, st, "pin", result.message);
}

async function promptBiometric(el: HTMLElement, status: AppLockStatus): Promise<void> {
  if (biometricPromptInFlight) return;
  biometricPromptInFlight = true;
  let result: AppLockUnlockResult;
  try {
    result = await invoke<AppLockUnlockResult>("app_lock_prompt_biometric");
  } catch (e) {
    biometricPromptInFlight = false;
    renderLockScreen(el, status, "pin", String(e));
    return;
  }
  biometricPromptInFlight = false;
  if (result.unlocked) {
    hideLockOverlay();
    await refreshLockState();
    return;
  }
  renderLockScreen(el, currentStatus ?? status, "pin", result.message);
}

async function forgotViaBiometric(el: HTMLElement, status: AppLockStatus): Promise<void> {
  // Buktikan biometric dulu, baru tampilkan form PIN baru.
  if (biometricPromptInFlight) return;
  biometricPromptInFlight = true;
  let result: AppLockUnlockResult;
  try {
    result = await invoke<AppLockUnlockResult>("app_lock_prompt_biometric");
  } catch (e) {
    biometricPromptInFlight = false;
    renderLockScreen(el, status, "forgot", String(e));
    return;
  }
  biometricPromptInFlight = false;
  if (!result.unlocked) {
    renderLockScreen(el, currentStatus ?? status, "forgot", result.message);
    return;
  }
  // Biometric sukses berarti pemilik sah: app sudah UNLOCKED di Rust
  // (unlocked_via == Biometric). Sekarang buat PIN baru (dua kali ketik);
  // setupNewPinAfterForgot memanggil app_lock_reset_pin_after_biometric,
  // yang di Rust memeriksa sesi biometric itu sebelum menulis PIN baru.
  renderLockScreen(el, currentStatus ?? status, "setup-new-pin");
}

async function setupNewPinAfterForgot(el: HTMLElement, newPin: string): Promise<void> {
  // Jalan A lupa PIN (app-lock.md bagian 6): sesi sedang UNLOCKED lewat
  // biometric (promptBiometric sukses di forgotViaBiometric). Rust memeriksa
  // unlocked_via == Biometric sebelum membungkus ulang rahasia dengan PIN
  // baru. PIN lama tidak dibutuhkan karena PIN lama itulah yang dilupakan.
  try {
    await invoke("app_lock_reset_pin_after_biometric", { newPin });
  } catch (e) {
    const st = currentStatus ?? ({} as AppLockStatus);
    renderLockScreen(el, st, "pin", String(e));
    return;
  }
  hideLockOverlay();
  await refreshLockState();
}

function bindWipeFlow(el: HTMLElement): void {
  const btn = el.querySelector<HTMLElement>("#app-lock-wipe-btn");
  const input = el.querySelector<HTMLInputElement>("#app-lock-wipe-confirm");
  const err = el.querySelector<HTMLElement>("#app-lock-wipe-error");
  if (!btn || !input) return;
  const HOLD_MS = 3000;
  let start = 0;
  const fail = (msg: string) => {
    if (err) err.textContent = msg;
  };
  btn.addEventListener("pointerdown", () => {
    if (input.value.trim() !== APP_LOCK_CONFIRM_TEXT) {
      fail(`Ketik persis: ${APP_LOCK_CONFIRM_TEXT}`);
      return;
    }
    start = Date.now();
    btn.classList.add("holding");
    holdTimer = window.setTimeout(() => {
      void wipeAllAccounts(el);
    }, HOLD_MS);
  });
  const cancel = () => {
    if (holdTimer !== null) {
      window.clearTimeout(holdTimer);
      holdTimer = null;
    }
    btn.classList.remove("holding");
    void start;
  };
  btn.addEventListener("pointerup", cancel);
  btn.addEventListener("pointerleave", cancel);
}

async function wipeAllAccounts(el: HTMLElement): Promise<void> {
  // Jalan B lupa PIN (app-lock.md bagian 6): hapus materi kunci, lalu hapus
  // tiap akun lewat remove_account yang sudah ada, lalu refresh.
  try {
    await invoke("app_lock_reset_forgot_pin", {
      confirmText: APP_LOCK_CONFIRM_TEXT,
    });
  } catch (e) {
    const err = el.querySelector<HTMLElement>("#app-lock-wipe-error");
    if (err) err.textContent = String(e);
    return;
  }
  const accounts = getAccounts();
  for (const acc of accounts) {
    try {
      await invoke("remove_account", {
        providerId: acc.providerId,
        uuid: acc.uuid,
      });
    } catch {
      // Satu akun gagal dihapus: lanjutkan yang lain, jangan berhenti.
    }
  }
  hideLockOverlay();
  await refreshLockState();
  window.location.reload();
}

function startLockoutCountdown(el: HTMLElement, status: AppLockStatus): void {
  if (lockoutTimer !== null) window.clearInterval(lockoutTimer);
  lockoutTimer = window.setInterval(() => {
    const left = Math.ceil((status.lockoutUntilMs - Date.now()) / 1000);
    if (left <= 0) {
      if (lockoutTimer !== null) window.clearInterval(lockoutTimer);
      lockoutTimer = null;
      void refreshLockState();
      return;
    }
    const errEl = el.querySelector<HTMLElement>("#app-lock-error");
    if (errEl) errEl.textContent = t("Coba lagi dalam {0} detik", String(left));
  }, 1000);
}

// ---------------------------------------------------------------------------
// Pengaturan: seksi "Kunci aplikasi" (HTML string, dirender main.ts)
// ---------------------------------------------------------------------------

export function renderAppLockSettings(
  status: AppLockStatus | null,
  biometricAvailable: boolean,
  biometricReason: string,
): string {
  const enabled = status?.configured ?? false;
  const bioOn = status?.biometricEnrolled ?? false;
  const bioNote = !biometricAvailable
    ? biometricReason === "none_enrolled"
      ? t("Belum ada sidik jari terdaftar. Daftarkan di Pengaturan HP.")
      : t("Tidak ada sensor sidik jari di HP ini")
    : t("Buka dengan sidik jari, tanpa ketik PIN");
  return `
  <section class="settings-section" data-settings-section="app-lock">
    <h3>${t("Kunci aplikasi")}</h3>
    <label class="settings-row">
      <span>${t("Kunci aplikasi")}<small>${t("Terkunci tiap buka app dan bila ditinggal 30 detik")}</small></span>
      <input id="app-lock-enabled" type="checkbox" ${enabled ? "checked" : ""} />
    </label>
    <label class="settings-row">
      <span>${t("Sidik jari")}<small>${bioNote}</small></span>
      <input id="app-lock-bio-enabled" type="checkbox" ${bioOn ? "checked" : ""} ${!enabled || !biometricAvailable ? "disabled" : ""} />
    </label>
    <div class="settings-row">
      <span>${t("Ubah PIN")}</span>
      <button id="app-lock-change-pin" type="button" ${!enabled ? "disabled" : ""}>${t("Ubah PIN")}</button>
    </div>
    <div class="settings-row">
      <span>${t("Kunci sekarang")}</span>
      <button id="app-lock-now" type="button" ${!enabled ? "disabled" : ""}>${t("Kunci sekarang")}</button>
    </div>
    <p class="settings-note">${t("PIN tidak pernah disimpan di HP dalam bentuk yang bisa dibaca. Bila lupa PIN dan tidak ada sidik jari, satu-satunya jalan adalah hapus semua akun lalu login ulang.")}</p>
  </section>`;
}

// ---------------------------------------------------------------------------
// Pengaturan: wiring event (dipanggil main.ts sesudah render Pengaturan)
// ---------------------------------------------------------------------------

export function bindAppLockSettings(
  root: HTMLElement,
  status: AppLockStatus | null,
): void {
  const enabledEl = root.querySelector<HTMLInputElement>("#app-lock-enabled");
  const bioEl = root.querySelector<HTMLInputElement>("#app-lock-bio-enabled");
  const changeBtn = root.querySelector<HTMLElement>("#app-lock-change-pin");
  const nowBtn = root.querySelector<HTMLElement>("#app-lock-now");

  enabledEl?.addEventListener("change", () => {
    if (enabledEl.checked) {
      // Menyalakan kunci = buat PIN baru. Overlay setup dipicu lewat event
      // kustom yang ditangani main.ts (lihat main-ts-integration.md titik 3):
      // main.ts menampilkan modal buat PIN lalu memanggil
      // app_lock_setup_pin. Di sini hanya kembalikan toggle bila batal.
      root.dispatchEvent(
        new CustomEvent("app-lock:setup-requested", { bubbles: true }),
      );
      enabledEl.checked = status?.configured ?? false;
    } else {
      // Mematikan kunci butuh PIN: minta lewat prompt PIN sederhana.
      const pin = window.prompt(t("Masukkan PIN untuk mematikan kunci"));
      if (pin === null) {
        enabledEl.checked = true;
        return;
      }
      void invoke("app_lock_set_enabled", { enabled: false, pin })
        .then(() => refreshLockState())
        .catch(() => {
          enabledEl.checked = true;
        });
    }
  });

  bioEl?.addEventListener("change", () => {
    const pin = window.prompt(t("Masukkan PIN untuk mengubah sidik jari"));
    if (pin === null) {
      bioEl.checked = status?.biometricEnrolled ?? false;
      return;
    }
    void invoke("app_lock_set_biometric_enabled", {
      enabled: bioEl.checked,
      pin,
    })
      .then(() => refreshLockState())
      .catch(() => {
        bioEl.checked = status?.biometricEnrolled ?? false;
      });
  });

  changeBtn?.addEventListener("click", () => {
    root.dispatchEvent(
      new CustomEvent("app-lock:change-pin-requested", { bubbles: true }),
    );
  });

  nowBtn?.addEventListener("click", () => {
    void invoke("app_lock_lock_now")
      .then(() => refreshLockState())
      .catch(() => {});
  });
}
