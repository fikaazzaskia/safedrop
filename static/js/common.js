/**
 * Utilitas antarmuka bersama untuk semua halaman SafeDrop.
 *
 * Hak cipta (c) 2026 Fika Azzaskia
 */

import { isWebCryptoAvailable } from "./crypto.js";

/** Menampilkan peringatan jika browser tidak berada pada konteks aman (HTTPS/localhost). */
export function checkSecureContextBanner() {
  const alertEl = document.getElementById("secure-context-alert");
  if (!alertEl) return;
  if (!isWebCryptoAvailable()) {
    alertEl.classList.remove("tersembunyi");
  }
}

/** Menyalin teks ke clipboard dan memberi umpan balik tertulis untuk pengguna & screen reader. */
export async function copyTextWithFeedback(text, buttonEl, defaultLabel = "Salin") {
  buttonEl.setAttribute("aria-live", "polite");
  try {
    await navigator.clipboard.writeText(text);
    buttonEl.textContent = "Tersalin";
    setTimeout(() => {
      buttonEl.textContent = defaultLabel;
    }, 1800);
  } catch {
    buttonEl.textContent = "Gagal salin";
    setTimeout(() => {
      buttonEl.textContent = defaultLabel;
    }, 1800);
  }
}

/** Memformat ukuran byte ke satuan yang mudah dibaca. */
export function formatBytes(bytes) {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

/** Memformat epoch detik Unix menjadi tanggal & jam lokal Indonesia. */
export function formatUnixTime(epochSeconds) {
  if (!epochSeconds) return "-";
  const date = new Date(epochSeconds * 1000);
  return new Intl.DateTimeFormat("id-ID", {
    dateStyle: "medium",
    timeStyle: "medium",
  }).format(date);
}

/** Mengekstrak ID rahasia jika pengguna menempelkan URL lengkap alih-alih ID saja. */
export function extractSecretId(inputValue) {
  const trimmed = String(inputValue || "").trim();
  if (!trimmed) return "";
  try {
    if (trimmed.includes("/s/")) {
      const url = new URL(trimmed, window.location.origin);
      const parts = url.pathname.split("/").filter(Boolean);
      const sIndex = parts.indexOf("s");
      if (sIndex !== -1 && parts[sIndex + 1]) {
        return parts[sIndex + 1];
      }
    }
  } catch {
    // Abaikan jika bukan URL valid, gunakan nilai apa adanya
  }
  return trimmed;
}

document.addEventListener("DOMContentLoaded", checkSecureContextBanner);
