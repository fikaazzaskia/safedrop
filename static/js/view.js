/**
 * Logika halaman Penerima (/s/<id>) SafeDrop beserta momen penghancuran pesan.
 *
 * Catatan penting desain sekali baca:
 * Pengambilan dan penghapusan ciphertext (consume) sengaja dilakukan melalui tombol
 * konfirmasi dan permintaan POST, BUKAN saat GET halaman dibuka. Tujuannya agar
 * pemindai pratinjau link otomatis (seperti WhatsApp, Telegram, atau antivirus)
 * tidak menghanguskan pesan sebelum penerima asli membukanya.
 *
 * Hak cipta (c) 2026 Fika Azzaskia
 */

import {
  base64ToBytes,
  decryptPayload,
  deriveKeyFromPassword,
  importRawAesKey,
  isWebCryptoAvailable,
  sanitizeFilename,
  verifyKey,
} from "./crypto.js";
import { copyTextWithFeedback, formatBytes } from "./common.js";

const viewRoot = document.getElementById("view-root");
const viewSurat = document.getElementById("view-surat");
const viewCapUnavailable = document.getElementById("view-cap-unavailable");
const secretId = viewRoot ? viewRoot.dataset.secretId : "";

const stateLoading = document.getElementById("state-loading");
const stateUnavailable = document.getElementById("state-unavailable");
const unavailableReason = document.getElementById("unavailable-reason");
const stateKeyError = document.getElementById("state-key-error");
const keyErrorReason = document.getElementById("key-error-reason");
const statePassword = document.getElementById("state-password");
const stateConfirm = document.getElementById("state-confirm");
const stateResult = document.getElementById("state-result");

const passwordForm = document.getElementById("password-form");
const decryptPasswordInput = document.getElementById("decrypt-password");
const toggleViewPasswordBtn = document.getElementById("toggle-view-password-btn");
const passwordErrorEl = document.getElementById("password-error");
const verifyPasswordBtn = document.getElementById("verify-password-btn");

const confirmErrorEl = document.getElementById("confirm-error");
const consumeBtn = document.getElementById("consume-btn");

const resultHeading = document.getElementById("result-heading");
const capTerhancur = document.getElementById("cap-terhancur");
const resultNotice = document.getElementById("result-notice");

const resultTextBox = document.getElementById("result-text-box");
const decryptedTextEl = document.getElementById("decrypted-text");
const copyDecryptedBtn = document.getElementById("copy-decrypted-btn");

const resultFileBox = document.getElementById("result-file-box");
const decryptedFileNameEl = document.getElementById("decrypted-file-name");
const decryptedFileSizeEl = document.getElementById("decrypted-file-size");
const downloadFileBtn = document.getElementById("download-file-btn");

const censorBarsEl = document.getElementById("censor-bars");
const skipHintEl = document.getElementById("skip-hint");
const destroyViewBtn = document.getElementById("destroy-view-btn");
const resultActionsActive = document.getElementById("result-actions-active");
const resultActionsDestroyed = document.getElementById("result-actions-destroyed");

let metaInfo = null;
let verifiedAesKey = null;
let pendingDownloadBlob = null;
let pendingDownloadName = "unduhan-safedrop";
let activeMode = "text";
let isDestroying = false;
let destroyRafId = null;

const CIPHER_GLYPHS = "#&%$*@?01XZWQ=+/:~";

function showState(targetEl) {
  [
    stateLoading,
    stateUnavailable,
    stateKeyError,
    statePassword,
    stateConfirm,
    stateResult,
  ].forEach((el) => el.classList.add("tersembunyi"));
  targetEl.classList.remove("tersembunyi");
}

function showUnavailable(message, stampText = "KEDALUWARSA") {
  viewCapUnavailable.textContent = stampText;
  unavailableReason.textContent = message;
  showState(stateUnavailable);
}

async function initializeView() {
  if (!secretId) {
    showUnavailable("ID link tidak valid. Periksa kembali link yang Anda terima.", "KEDALUWARSA");
    return;
  }

  if (!isWebCryptoAvailable()) {
    showUnavailable(
      "Dekripsi membutuhkan koneksi aman (HTTPS atau localhost). Buka link ini lewat HTTPS.",
      "KEDALUWARSA"
    );
    return;
  }

  try {
    // Tahap 1: Ambil metadata dan verifier tanpa menghapus pesan di server
    const resp = await fetch(`/api/secrets/${encodeURIComponent(secretId)}/meta`, {
      method: "GET",
      cache: "no-store",
    });

    if (resp.status === 404) {
      showUnavailable("Link ini tidak ditemukan atau masa berlakunya sudah habis.", "KEDALUWARSA");
      return;
    }
    if (resp.status === 410) {
      showUnavailable("Pesan ini sudah dibuka sebelumnya atau telah dicabut pengirim.", "DIBUKA");
      return;
    }

    const data = await resp.json().catch(() => ({}));
    if (!resp.ok) {
      showUnavailable(data.error || "Gagal memeriksa ketersediaan link.", "KEDALUWARSA");
      return;
    }

    metaInfo = data;

    if (metaInfo.has_password) {
      showState(statePassword);
      decryptPasswordInput.focus();
      return;
    }

    // Tahap 2 (tanpa sandi): Ambil kunci dari fragmen URL (#)
    const fragmentKey = window.location.hash ? window.location.hash.slice(1).trim() : "";
    if (!fragmentKey) {
      showState(stateKeyError);
      return;
    }

    let candidateKey = null;
    try {
      candidateKey = await importRawAesKey(fragmentKey);
    } catch {
      showState(stateKeyError);
      return;
    }

    // Tahap 3: Verifikasi kunci terhadap verifier sebelum memanggil consume
    const valid = await verifyKey(candidateKey, metaInfo.verifier, metaInfo.verifier_iv);
    if (!valid) {
      keyErrorReason.textContent =
        "Kunci dekripsi tidak cocok. Pesan belum hilang, pastikan seluruh link tersalin utuh.";
      showState(stateKeyError);
      return;
    }

    verifiedAesKey = candidateKey;
    showState(stateConfirm);
  } catch {
    showUnavailable("Gagal menghubungi server. Periksa koneksi Anda lalu muat ulang halaman.", "KEDALUWARSA");
  }
}

toggleViewPasswordBtn.addEventListener("click", () => {
  const isPw = decryptPasswordInput.type === "password";
  decryptPasswordInput.type = isPw ? "text" : "password";
  toggleViewPasswordBtn.textContent = isPw ? "Sembunyikan" : "Tampilkan";
});

passwordForm.addEventListener("submit", async (ev) => {
  ev.preventDefault();
  passwordErrorEl.classList.add("tersembunyi");

  const password = decryptPasswordInput.value;
  if (!password) {
    passwordErrorEl.textContent = "Masukkan sandi terlebih dahulu.";
    passwordErrorEl.classList.remove("tersembunyi");
    return;
  }

  verifyPasswordBtn.disabled = true;
  verifyPasswordBtn.textContent = "Memeriksa sandi…";

  try {
    const saltBytes = base64ToBytes(metaInfo.salt);
    const candidateKey = await deriveKeyFromPassword(
      password,
      saltBytes,
      metaInfo.kdf_iterations,
      ["decrypt"]
    );
    saltBytes.fill(0);

    const valid = await verifyKey(candidateKey, metaInfo.verifier, metaInfo.verifier_iv);
    if (!valid) {
      // Jangan panggil consume jika sandi salah agar pesan tidak hangus
      passwordErrorEl.textContent = "Sandi salah. Pesan belum hilang, silakan coba lagi.";
      passwordErrorEl.classList.remove("tersembunyi");
      decryptPasswordInput.select();
      return;
    }

    verifiedAesKey = candidateKey;
    decryptPasswordInput.value = "";
    showState(stateConfirm);
  } catch {
    passwordErrorEl.textContent = "Gagal memverifikasi sandi. Coba lagi.";
    passwordErrorEl.classList.remove("tersembunyi");
  } finally {
    verifyPasswordBtn.disabled = false;
    verifyPasswordBtn.textContent = "Buka kunci";
  }
});

consumeBtn.addEventListener("click", async () => {
  if (!verifiedAesKey) return;
  confirmErrorEl.classList.add("tersembunyi");
  consumeBtn.disabled = true;
  consumeBtn.textContent = "Membuka pesan…";

  try {
    // Tahap 4: Hanya saat tombol ditekan, panggil POST consume (atomik sekali baca)
    const resp = await fetch(`/api/secrets/${encodeURIComponent(secretId)}/consume`, {
      method: "POST",
      cache: "no-store",
    });

    if (resp.status === 404) {
      showUnavailable("Link ini tidak ditemukan atau masa berlakunya baru saja habis.", "KEDALUWARSA");
      return;
    }
    if (resp.status === 410) {
      showUnavailable("Pesan ini sudah dibuka sebelumnya atau telah dicabut pengirim.", "DIBUKA");
      return;
    }

    const data = await resp.json().catch(() => ({}));
    if (!resp.ok) {
      throw new Error(data.error || "Gagal mengambil data terenkripsi dari server.");
    }

    // Tahap 5: Dekripsi ciphertext secara lokal
    const { meta, content } = await decryptPayload(
      verifiedAesKey,
      data.ciphertext,
      data.iv
    );

    if (meta.type === "text") {
      activeMode = "text";
      const decodedText = new TextDecoder("utf-8", { fatal: true }).decode(content);
      // Wajib pakai textContent, dilarang keras innerHTML untuk mencegah XSS
      decryptedTextEl.textContent = decodedText;
      content.fill(0);
      resultTextBox.classList.remove("tersembunyi");
      resultFileBox.classList.add("tersembunyi");
      copyDecryptedBtn.classList.remove("tersembunyi");
      downloadFileBtn.classList.add("tersembunyi");
    } else {
      activeMode = "file";
      pendingDownloadName = sanitizeFilename(meta.name);
      // Selalu paksa MIME application/octet-stream saat mengunduh
      pendingDownloadBlob = new Blob([content], { type: "application/octet-stream" });
      content.fill(0);

      const formattedSize = formatBytes(pendingDownloadBlob.size);
      decryptedFileNameEl.textContent = pendingDownloadName;
      decryptedFileSizeEl.textContent = formattedSize;
      downloadFileBtn.textContent = `Unduh file (${pendingDownloadName}, ${formattedSize})`;

      resultFileBox.classList.remove("tersembunyi");
      resultTextBox.classList.add("tersembunyi");
      downloadFileBtn.classList.remove("tersembunyi");
      copyDecryptedBtn.classList.add("tersembunyi");
    }

    // Tahap 6: Bersihkan kunci dan fragmen URL dari memori/riwayat sebisa mungkin
    verifiedAesKey = null;
    metaInfo = null;
    if (window.location.hash) {
      window.history.replaceState(null, "", window.location.pathname);
    }

    showState(stateResult);
  } catch (err) {
    confirmErrorEl.textContent =
      err instanceof Error ? err.message : "Gagal mendekripsi pesan.";
    confirmErrorEl.classList.remove("tersembunyi");
    consumeBtn.disabled = false;
    consumeBtn.textContent = "Buka pesan";
  }
});

copyDecryptedBtn.addEventListener("click", () => {
  copyTextWithFeedback(decryptedTextEl.textContent || "", copyDecryptedBtn, "Salin");
});

downloadFileBtn.addEventListener("click", () => {
  if (!pendingDownloadBlob) return;
  const objectUrl = URL.createObjectURL(pendingDownloadBlob);
  const anchor = document.createElement("a");
  anchor.href = objectUrl;
  anchor.download = pendingDownloadName;
  document.body.appendChild(anchor);
  anchor.click();
  anchor.remove();
  setTimeout(() => URL.revokeObjectURL(objectUrl), 1000);
});

/** Menyelesaikan momen penghancuran ke kondisi akhir bilah sensor + cap TERHANCUR. */
function finalizeDestruction() {
  if (destroyRafId !== null) {
    cancelAnimationFrame(destroyRafId);
    destroyRafId = null;
  }
  isDestroying = false;

  // Hapus teks dan blob hasil dekripsi dari memori DOM
  decryptedTextEl.textContent = "";
  decryptedFileNameEl.textContent = "";
  decryptedFileSizeEl.textContent = "";
  pendingDownloadBlob = null;

  resultTextBox.classList.add("tersembunyi");
  resultFileBox.classList.add("tersembunyi");
  skipHintEl.classList.add("tersembunyi");
  censorBarsEl.classList.remove("tersembunyi");

  resultHeading.textContent = "Terhancurkan";
  resultNotice.textContent =
    "Isi pesan telah dihancurkan dari server dan dari tampilan halaman ini.";

  capTerhancur.classList.remove("tersembunyi");
  capTerhancur.classList.add("cap-muncul");

  resultActionsActive.classList.add("tersembunyi");
  resultActionsDestroyed.classList.remove("tersembunyi");
}

function scrambleString(source, progress) {
  const chars = Array.from(source);
  const cut = Math.floor(chars.length * progress);
  for (let i = 0; i < cut; i += 1) {
    const ch = chars[i];
    if (ch !== "\n" && ch !== " ") {
      chars[i] = CIPHER_GLYPHS[(i * 7 + Math.floor(progress * 97)) % CIPHER_GLYPHS.length];
    }
  }
  return chars.join("");
}

/**
 * Menjalankan animasi penghancuran maks 1,4 detik (acak huruf -> bilah sensor -> cap TERHANCUR).
 * Dapat dilewati dengan klik di kertas surat dan menghormati prefers-reduced-motion.
 */
function startDestruction() {
  if (isDestroying) return;

  const prefersReduced = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
  if (prefersReduced) {
    finalizeDestruction();
    return;
  }

  isDestroying = true;
  resultActionsActive.classList.add("tersembunyi");
  skipHintEl.classList.remove("tersembunyi");

  const originalText =
    activeMode === "text"
      ? (decryptedTextEl.textContent || "")
      : `${decryptedFileNameEl.textContent} (${decryptedFileSizeEl.textContent})`;
  const startTime = performance.now();
  const SCRAMBLE_MS = 750;
  const TOTAL_MS = 1200;

  const onSkip = () => {
    viewSurat.removeEventListener("click", onSkip);
    finalizeDestruction();
  };
  viewSurat.addEventListener("click", onSkip);

  function step(now) {
    if (!isDestroying) return;
    const elapsed = now - startTime;

    if (elapsed < SCRAMBLE_MS) {
      const p = Math.min(1, elapsed / SCRAMBLE_MS);
      const scrambled = scrambleString(originalText, p);
      if (activeMode === "text") {
        decryptedTextEl.textContent = scrambled;
      } else {
        decryptedFileNameEl.textContent = scrambled;
      }
      destroyRafId = requestAnimationFrame(step);
      return;
    }

    if (elapsed < TOTAL_MS) {
      resultTextBox.classList.add("tersembunyi");
      resultFileBox.classList.add("tersembunyi");
      censorBarsEl.classList.remove("tersembunyi");
      destroyRafId = requestAnimationFrame(step);
      return;
    }

    viewSurat.removeEventListener("click", onSkip);
    finalizeDestruction();
  }

  destroyRafId = requestAnimationFrame(step);
}

destroyViewBtn.addEventListener("click", (ev) => {
  ev.stopPropagation();
  startDestruction();
});

document.addEventListener("DOMContentLoaded", initializeView);
