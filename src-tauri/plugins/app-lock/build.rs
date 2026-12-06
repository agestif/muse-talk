// Build plugin app-lock (BARU, ditulis builder verifikasi; tidak ada di paket fase0).
// Meniru src-tauri/plugins/account-session/build.rs. Tanpa file ini,
// tauri-plugin tidak menghasilkan binding Android dan build Android gagal.
// iOS sengaja tidak didaftarkan: tidak ada sumber iOS di paket ini (TODO F0-L5).
const COMMANDS: &[&str] = &[];

fn main() {
  tauri_plugin::Builder::new(COMMANDS)
    .android_path("android")
    .build();
}
