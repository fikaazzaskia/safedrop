/**
 * Logika halaman Cek status dan cabut link SafeDrop.
 *
 * Hak cipta (c) 2026 Fika Azzaskia
 */

import { extractSecretId, formatUnixTime } from "./common.js";

const statusForm = document.getElementById("status-form");
const secretIdInput = document.getElementById("status-secret-id");
const tokenInput = document.getElementById("status-token");
const statusErrorEl = document.getElementById("status-error");
const checkStatusBtn = document.getElementById("check-status-btn");
const revokeStatusBtn = document.getElementById("revoke-status-btn");

const statusResultEl = document.getElementById("status-result");
const statusBadgeEl = document.getElementById("status-badge");
const statusSummaryEl = document.getElementById("status-summary");
const statusCreatedEl = document.getElementById("status-created");
const statusExpiresEl = document.getElementById("status-expires");
const statusOpenedEl = document.getElementById("status-opened");

const revokeDialog = document.getElementById("revoke-dialog");
const revokeCancelBtn = document.getElementById("revoke-cancel-btn");
const revokeConfirmBtn = document.getElementById("revoke-confirm-btn");

function showError(message) {
  statusErrorEl.textContent = message;
  statusErrorEl.classList.remove("tersembunyi");
}

function clearError() {
  statusErrorEl.textContent = "";
  statusErrorEl.classList.add("tersembunyi");
}

function renderStatus(data) {
  const statusMap = {
    active: {
      label: "AKTIF",
      stampClass: "cap-hijau",
      summary: "Link masih aktif dan belum dibuka penerima.",
    },
    opened: {
      label: `DIBUKA pukul ${formatUnixTime(data.opened_at)}`,
      stampClass: "cap-tinta",
      summary: "Pesan sudah dibuka penerima dan salinan di server telah dihapus.",
    },
    revoked: {
      label: "DICABUT",
      stampClass: "cap-merah",
      summary: "Link telah dicabut oleh pengirim dan tidak dapat dibuka lagi.",
    },
    expired: {
      label: "KEDALUWARSA",
      stampClass: "cap-merah",
      summary: "Masa berlaku link telah habis.",
    },
  };

  const info = statusMap[data.status] || {
    label: String(data.status || "").toUpperCase(),
    stampClass: "cap-tinta",
    summary: "",
  };

  statusBadgeEl.className = `cap-stempel ${info.stampClass}`;
  statusBadgeEl.textContent = info.label;
  statusSummaryEl.textContent = info.summary;
  statusCreatedEl.textContent = formatUnixTime(data.created_at);
  statusExpiresEl.textContent = formatUnixTime(data.expires_at);
  statusOpenedEl.textContent = data.opened_at ? formatUnixTime(data.opened_at) : "Belum dibuka";
  statusResultEl.classList.remove("tersembunyi");
}

async function fetchStatus() {
  clearError();
  statusResultEl.classList.add("tersembunyi");

  const secretId = extractSecretId(secretIdInput.value);
  const token = tokenInput.value.trim();

  if (!secretId || !token) {
    showError("Isi ID link dan token pencabut terlebih dahulu.");
    return;
  }

  checkStatusBtn.disabled = true;
  try {
    const resp = await fetch(`/api/secrets/${encodeURIComponent(secretId)}/status`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ delete_token: token }),
    });
    const data = await resp.json().catch(() => ({}));
    if (!resp.ok) {
      showError(data.error || "Link tidak ditemukan atau token pencabut salah.");
      return;
    }
    renderStatus(data);
  } catch {
    showError("Gagal menghubungi server. Periksa koneksi Anda.");
  } finally {
    checkStatusBtn.disabled = false;
  }
}

statusForm.addEventListener("submit", async (ev) => {
  ev.preventDefault();
  await fetchStatus();
});

revokeStatusBtn.addEventListener("click", () => {
  clearError();
  const secretId = extractSecretId(secretIdInput.value);
  const token = tokenInput.value.trim();

  if (!secretId || !token) {
    showError("Isi ID link dan token pencabut sebelum mencabut link.");
    return;
  }

  if (typeof revokeDialog.showModal === "function") {
    revokeDialog.showModal();
  }
});

revokeCancelBtn.addEventListener("click", () => {
  revokeDialog.close();
});

revokeConfirmBtn.addEventListener("click", async () => {
  revokeDialog.close();
  const secretId = extractSecretId(secretIdInput.value);
  const token = tokenInput.value.trim();
  if (!secretId || !token) return;

  revokeStatusBtn.disabled = true;
  try {
    const resp = await fetch(`/api/secrets/${encodeURIComponent(secretId)}`, {
      method: "DELETE",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ delete_token: token }),
    });
    const data = await resp.json().catch(() => ({}));
    if (!resp.ok) {
      showError(data.error || "Gagal mencabut link.");
      return;
    }
    await fetchStatus();
  } catch {
    showError("Gagal menghubungi server. Periksa koneksi Anda.");
  } finally {
    revokeStatusBtn.disabled = false;
  }
});
