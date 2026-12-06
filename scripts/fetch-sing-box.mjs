import { chmodSync, existsSync, mkdirSync, rmSync, statSync } from "node:fs";
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { join, resolve } from "node:path";

const SING_BOX_VERSION = "1.11.4";

// TODO-HASH-ISI-DI-CI: isi dari halaman rilis resmi SagerNet v1.11.4.
// JANGAN isi dari sumber lain. Build GAGAL bila hash target masih TODO.
const SING_BOX_SHA256 = {
  "sing-box-1.11.4-darwin-arm64.tar.gz": "TODO-HASH-ISI-DI-CI",
  "sing-box-1.11.4-darwin-amd64.tar.gz": "TODO-HASH-ISI-DI-CI",
  "sing-box-1.11.4-windows-amd64.zip": "TODO-HASH-ISI-DI-CI",
  "sing-box-1.11.4-linux-amd64.tar.gz": "TODO-HASH-ISI-DI-CI",
  "sing-box-1.11.4-android-arm64.tar.gz": "TODO-HASH-ISI-DI-CI",
  "sing-box-1.11.4-android-armv7.tar.gz": "TODO-HASH-ISI-DI-CI",
  "sing-box-1.11.4-android-amd64.tar.gz": "TODO-HASH-ISI-DI-CI",
  "sing-box-1.11.4-android-386.tar.gz": "TODO-HASH-ISI-DI-CI",
};

function sha256Hex(buf) {
  return createHash("sha256").update(buf).digest("hex");
}
const TARGET_ASSETS = {
  "aarch64-apple-darwin": {
    archive: `sing-box-${SING_BOX_VERSION}-darwin-arm64.tar.gz`,
    binName: "sing-box",
    outName: "sing-box-aarch64-apple-darwin",
    isZip: false,
  },
  "x86_64-apple-darwin": {
    archive: `sing-box-${SING_BOX_VERSION}-darwin-amd64.tar.gz`,
    binName: "sing-box",
    outName: "sing-box-x86_64-apple-darwin",
    isZip: false,
  },
  "x86_64-pc-windows-msvc": {
    archive: `sing-box-${SING_BOX_VERSION}-windows-amd64.zip`,
    binName: "sing-box.exe",
    outName: "sing-box-x86_64-pc-windows-msvc.exe",
    isZip: true,
  },
  "x86_64-unknown-linux-gnu": {
    archive: `sing-box-${SING_BOX_VERSION}-linux-amd64.tar.gz`,
    binName: "sing-box",
    outName: "sing-box-x86_64-unknown-linux-gnu",
    isZip: false,
  },
  "aarch64-linux-android": {
    archive: `sing-box-${SING_BOX_VERSION}-android-arm64.tar.gz`,
    binName: "sing-box",
    outName: "sing-box-aarch64-linux-android",
    isZip: false,
  },
  "armv7-linux-androideabi": {
    archive: `sing-box-${SING_BOX_VERSION}-android-armv7.tar.gz`,
    binName: "sing-box",
    outName: "sing-box-armv7-linux-androideabi",
    isZip: false,
  },
  "x86_64-linux-android": {
    archive: `sing-box-${SING_BOX_VERSION}-android-amd64.tar.gz`,
    binName: "sing-box",
    outName: "sing-box-x86_64-linux-android",
    isZip: false,
  },
  "i686-linux-android": {
    archive: `sing-box-${SING_BOX_VERSION}-android-386.tar.gz`,
    binName: "sing-box",
    outName: "sing-box-i686-linux-android",
    isZip: false,
  },
};

function defaultHostTargets() {
  if (process.platform === "darwin") {
    return process.arch === "arm64" ? ["aarch64-apple-darwin"] : ["x86_64-apple-darwin"];
  }
  if (process.platform === "win32") {
    return ["x86_64-pc-windows-msvc"];
  }
  return [];
}

function parseTargetsArg(argv) {
  const idx = argv.indexOf("--targets");
  if (idx >= 0 && argv[idx + 1]) {
    return argv[idx + 1]
      .split(",")
      .map((s) => s.trim())
      .filter(Boolean);
  }
  return defaultHostTargets();
}

async function fetchBinaryForTarget(target, binDir) {
  const spec = TARGET_ASSETS[target];
  if (!spec) {
    throw new Error(`Unsupported sing-box target triple: ${target}`);
  }
  const destPath = join(binDir, spec.outName);
  // Cache binary tidak dipercaya begitu saja: hash arsip sudah diperiksa
  // saat unduh (Hunk 2). Bila file tujuan sudah ada, tetap verifikasi
  // ulang dengan menjalankan `sing-box version` dan membandingkan keluaran
  // dengan versi yang diharapkan; bila gagal, unduh ulang.
  if (existsSync(destPath) && statSync(destPath).size > 1024 * 1024) {
    try {
      const out = execFileSync(destPath, ["version"], { encoding: "utf8" });
      if (out.includes(`version ${SING_BOX_VERSION}`)) {
        console.log(`[sing-box] already present and version matches: ${destPath}`);
        return;
      }
    } catch {
      // Lanjut ke unduh ulang di bawah.
    }
    console.log(`[sing-box] cached binary tidak cocok, unduh ulang: ${destPath}`);
  }

  const url = `https://github.com/SagerNet/sing-box/releases/download/v${SING_BOX_VERSION}/${spec.archive}`;
  console.log(`[sing-box] downloading ${url}`);
  const resp = await fetch(url, { redirect: "follow" });
  if (!resp.ok) {
    throw new Error(`Failed to download ${url}: HTTP ${resp.status}`);
  }
  const bytes = Buffer.from(await resp.arrayBuffer());
  const want = SING_BOX_SHA256[spec.archive];
  if (!want || want === "TODO-HASH-ISI-DI-CI" || !/^[0-9a-f]{64}$/.test(want)) {
    throw new Error(
      `SHA-256 untuk ${spec.archive} belum diisi (TODO-HASH-ISI-DI-CI). Isi dari halaman rilis resmi SagerNet v1.11.4, jangan lanjut tanpa hash.`,
    );
  }
  const got = sha256Hex(bytes);
  if (got !== want.toLowerCase()) {
    throw new Error(
      `SHA-256 ${spec.archive} tidak cocok: didapat ${got}, diharapkan ${want}. Hapus file dan unduh ulang dari rilis resmi.`,
    );
  }
  console.log(`[sing-box] SHA-256 cocok: ${spec.archive}`);
  const tmpDir = join(binDir, `.tmp-${target}`);
  rmSync(tmpDir, { recursive: true, force: true });
  mkdirSync(tmpDir, { recursive: true });

  const archivePath = join(tmpDir, spec.archive);
  const { writeFileSync, copyFileSync } = await import("node:fs");
  writeFileSync(archivePath, bytes);

  try {
    if (spec.isZip) {
      if (process.platform === "win32") {
        try {
          execFileSync("tar", ["-xf", archivePath, "-C", tmpDir], { stdio: "inherit" });
        } catch {
          execFileSync(
            "powershell",
            [
              "-NoProfile",
              "-Command",
              `Add-Type -AssemblyName System.IO.Compression.FileSystem; [System.IO.Compression.ZipFile]::ExtractToDirectory('${archivePath.replaceAll("'", "''")}', '${tmpDir.replaceAll("'", "''")}')`,
            ],
            { stdio: "inherit" }
          );
        }
      } else {
        execFileSync("unzip", ["-oq", archivePath, "-d", tmpDir], { stdio: "inherit" });
      }
    } else {
      execFileSync("tar", ["-xzf", archivePath, "-C", tmpDir], { stdio: "inherit" });
    }
    const innerFolder = spec.archive.replace(/(\.tar\.gz|\.zip)$/, "");
    const extracted = join(tmpDir, innerFolder, spec.binName);
    if (!existsSync(extracted)) {
      throw new Error(`Expected binary not found in archive: ${extracted}`);
    }
    copyFileSync(extracted, destPath);
    if (!spec.isZip) {
      chmodSync(destPath, 0o755);
    }
    console.log(`[sing-box] ready: ${destPath}`);
  } finally {
    rmSync(tmpDir, { recursive: true, force: true });
  }
}

async function main() {
  const targets = parseTargetsArg(process.argv.slice(2));
  if (targets.length === 0) {
    console.log("[sing-box] no targets to fetch on this platform");
    return;
  }
  const binDir = resolve(process.cwd(), "src-tauri", "binaries");
  mkdirSync(binDir, { recursive: true });
  for (const target of targets) {
    await fetchBinaryForTarget(target, binDir);
  }
  if (process.platform === "darwin") {
    const arm64Bin = join(binDir, "sing-box-aarch64-apple-darwin");
    const x64Bin = join(binDir, "sing-box-x86_64-apple-darwin");
    const universalBin = join(binDir, "sing-box-universal-apple-darwin");
    if (existsSync(arm64Bin) && existsSync(x64Bin)) {
      execFileSync("lipo", ["-create", "-output", universalBin, arm64Bin, x64Bin], {
        stdio: "inherit",
      });
      chmodSync(universalBin, 0o755);
      console.log(`[sing-box] ready: ${universalBin}`);
    }
  }
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
