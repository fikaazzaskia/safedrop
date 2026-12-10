/**
 * Logika halaman Beranda / Segel dan buat link SafeDrop.
 *
 * Hak cipta (c) 2026 Fika Azzaskia
 */

import {
  MAX_FILE_BYTES,
  MAX_TEXT_LENGTH,
  encryptSecret,
  isWebCryptoAvailable,
} from "./crypto.js";
import { copyTextWithFeedback, formatBytes, formatUnixTime } from "./common.js";

let currentMode = "text";
let selectedFile = null;
let lastSecretId = "";
let lastDeleteToken = "";

const capTersegel = document.getElementById("cap-tersegel");

const createSection = document.getElementById("create-section");
const resultSection = document.getElementById("result-section");

const tabBtnText = document.getElementById("tab-btn-text");
const tabBtnFile = document.getElementById("tab-btn-file");
const panelText = document.getElementById("panel-text");
const panelFile = document.getElementById("panel-file");

const secretTextEl = document.getElementById("secret-text");
const textCounterEl = document.getElementById("text-counter");

const fileDropzone = document.getElementById("file-dropzone");
const secretFileInput = document.getElementById("secret-file");
const chooseFileBtn = document.getElementById("choose-file-btn");
const selectedFileInfo = document.getElementById("selected-file-info");
const selectedFileName = document.getElementById("selected-file-name");
const selectedFileSize = document.getElementById("selected-file-size");
const clearFileBtn = document.getElementById("clear-file-btn");

const ttlSelect = document.getElementById("ttl-select");
const usePasswordCheckbox = document.getElementById("use-password");
const passwordGroup = document.getElementById("password-group");
const secretPasswordInput = document.getElementById("secret-password");
const togglePasswordBtn = document.getElementById("toggle-password-btn");
const strengthBars = document.getElementById("password-strength-bars");
const strengthLabel = document.getElementById("password-strength-label");

const createForm = document.getElementById("create-form");
const createErrorEl = document.getElementById("create-error");
const submitBtn = document.getElementById("submit-btn");

const generatedLinkEl = document.getElementById("generated-link");
const copyLinkBtn = document.getElementById("copy-link-btn");
const linkPasswordNote = document.getElementById("link-password-note");
const generatedTokenEl = document.getElementById("generated-token");
const copyTokenBtn = document.getElementById("copy-token-btn");
const generatedIdEl = document.getElementById("generated-id");
const generatedExpiresEl = document.getElementById("generated-expires");

const inlineStatusBox = document.getElementById("inline-status-box");
const inlineStatusBtn = document.getElementById("inline-status-btn");
const inlineRevokeBtn = document.getElementById("inline-revoke-btn");
const createAnotherBtn = document.getElementById("create-another-btn");

const inlineRevokeDialog = document.getElementById("inline-revoke-dialog");
const inlineRevokeCancel = document.getElementById("inline-revoke-cancel");
const inlineRevokeConfirm = document.getElementById("inline-revoke-confirm");

function showError(message) {
  createErrorEl.textContent = message;
  createErrorEl.classList.remove("tersembunyi");
}

function clearError() {
  createErrorEl.textContent = "";
  createErrorEl.classList.add("tersembunyi");
}

function switchMode(mode) {
  currentMode = mode;
  clearError();
  const isText = mode === "text";
  tabBtnText.classList.toggle("aktif", isText);
  tabBtnText.setAttribute("aria-selected", String(isText));
  tabBtnFile.classList.toggle("aktif", !isText);
  tabBtnFile.setAttribute("aria-selected", String(!isText));
  panelText.classList.toggle("tersembunyi", !isText);
  panelFile.classList.toggle("tersembunyi", isText);
}

function setSelectedFile(file) {
  clearError();
  if (!file) {
    selectedFile = null;
    secretFileInput.value = "";
    selectedFileInfo.classList.add("tersembunyi");
    fileDropzone.classList.remove("tersembunyi");
    return;
  }
  if (file.size === 0) {
    showError("File kosong tidak dapat dikirim. Pilih file lain yang berisi data.");
    return;
  }
  if (file.size > MAX_FILE_BYTES) {
    showError("Ukuran file melebihi 5 MB. Pilih file yang lebih kecil.");
    return;
  }
  selectedFile = file;
  selectedFileName.textContent = file.name;
  selectedFileSize.textContent = formatBytes(file.size);
  selectedFileInfo.classList.remove("tersembunyi");
  fileDropzone.classList.add("tersembunyi");
}

function updatePasswordStrength(password) {
  strengthBars.classList.remove("lemah", "sedang", "kuat");
  if (!password) {
    strengthLabel.textContent = "Belum diisi";
    return;
  }
  let score = 0;
  if (password.length >= 8) score += 1;
  if (password.length >= 12) score += 1;
  if (/[a-z]/.test(password) && /[A-Z]/.test(password)) score += 1;
  if (/[0-9]/.test(password)) score += 1;
  if (/[^A-Za-z0-9]/.test(password)) score += 1;

  if (score <= 2) {
    strengthBars.classList.add("lemah");
    strengthLabel.textContent = "Lemah";
  } else if (score <= 3) {
    strengthBars.classList.add("sedang");
    strengthLabel.textContent = "Sedang";
  } else {
    strengthBars.classList.add("kuat");
    strengthLabel.textContent = "Kuat";
  }
}

tabBtnText.addEventListener("click", () => switchMode("text"));
tabBtnFile.addEventListener("click", () => switchMode("file"));

secretTextEl.addEventListener("input", () => {
  const len = secretTextEl.value.length;
  textCounterEl.textContent = `${len.toLocaleString("id-ID")} / 20.000`;
});

chooseFileBtn.addEventListener("click", (ev) => {
  ev.stopPropagation();
  secretFileInput.click();
});

fileDropzone.addEventListener("dragover", (ev) => {
  ev.preventDefault();
  fileDropzone.classList.add("sedang-seret");
});

fileDropzone.addEventListener("dragleave", () => {
  fileDropzone.classList.remove("sedang-seret");
});

fileDropzone.addEventListener("drop", (ev) => {
  ev.preventDefault();
  fileDropzone.classList.remove("sedang-seret");
  const file = ev.dataTransfer && ev.dataTransfer.files && ev.dataTransfer.files[0];
  if (file) setSelectedFile(file);
});

secretFileInput.addEventListener("change", () => {
  const file = secretFileInput.files && secretFileInput.files[0];
  setSelectedFile(file || null);
});

clearFileBtn.addEventListener("click", () => {
  setSelectedFile(null);
  secretFileInput.click();
});

usePasswordCheckbox.addEventListener("change", () => {
  const enabled = usePasswordCheckbox.checked;
  passwordGroup.classList.toggle("tersembunyi", !enabled);
  if (!enabled) {
    secretPasswordInput.value = "";
    updatePasswordStrength("");
  }
});

secretPasswordInput.addEventListener("input", () => {
  updatePasswordStrength(secretPasswordInput.value);
});

togglePasswordBtn.addEventListener("click", () => {
  const isPw = secretPasswordInput.type === "password";
  secretPasswordInput.type = isPw ? "text" : "password";
  togglePasswordBtn.textContent = isPw ? "Sembunyikan" : "Tampilkan";
});

createForm.addEventListener("submit", async (ev) => {
  ev.preventDefault();
  clearError();

  if (!isWebCryptoAvailable()) {
    showError("Enkripsi gagal karena koneksi tidak aman. Buka halaman ini lewat HTTPS atau localhost.");
    return;
  }

  const usePassword = usePasswordCheckbox.checked;
  const password = usePassword ? secretPasswordInput.value : "";
  if (usePassword && password.length < 4) {
    showError("Sandi terlalu pendek. Gunakan minimal 4 karakter.");
    return;
  }

  if (currentMode === "text") {
    if (!secretTextEl.value) {
      showError("Isi catatan belum diisi. Tulis pesan sebelum menyegel.");
      return;
    }
    if (secretTextEl.value.length > MAX_TEXT_LENGTH) {
      showError("Catatan melebihi batas 20.000 karakter. Persingkat teks terlebih dahulu.");
      return;
    }
  } else {
    if (!selectedFile) {
      showError("Belum ada file yang dipilih. Pilih satu file sebelum menyegel.");
      return;
    }
  }

  submitBtn.disabled = true;
  submitBtn.textContent = "Mengenkripsi di browser…";

  try {
    let fileBytes = null;
    let fileName = "";
    let fileMime = "application/octet-stream";

    if (currentMode === "file") {
      const buf = await selectedFile.arrayBuffer();
      fileBytes = new Uint8Array(buf);
      fileName = selectedFile.name;
      fileMime = selectedFile.type || "application/octet-stream";
    }

    const ttlSeconds = Number.parseInt(ttlSelect.value, 10);
    const { payloadForServer, fragmentKey, deleteToken } = await encryptSecret({
      mode: currentMode,
      text: secretTextEl.value,
      fileBytes,
      fileName,
      fileMime,
      password,
      ttlSeconds,
    });

    if (fileBytes) fileBytes.fill(0);

    submitBtn.textContent = "Menyegel amplop…";
    const resp = await fetch("/api/secrets", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payloadForServer),
    });

    const data = await resp.json().catch(() => ({}));
    if (!resp.ok) {
      throw new Error(data.error || "Server menolak penyimpanan data terenkripsi.");
    }

    lastSecretId = data.id;
    lastDeleteToken = deleteToken;

    const fullLink = fragmentKey
      ? `${window.location.origin}/s/${data.id}#${fragmentKey}`
      : `${window.location.origin}/s/${data.id}`;

    generatedLinkEl.value = fullLink;
    generatedTokenEl.value = deleteToken;
    generatedIdEl.textContent = data.id;
    generatedExpiresEl.textContent = formatUnixTime(data.expires_at);
    linkPasswordNote.classList.toggle("tersembunyi", !usePassword);

    inlineStatusBox.classList.add("tersembunyi");
    inlineRevokeBtn.disabled = false;

    // Bersihkan input sensitif dari form setelah berhasil dienkripsi
    secretTextEl.value = "";
    textCounterEl.textContent = "0 / 20.000";
    secretPasswordInput.value = "";
    updatePasswordStrength("");
    setSelectedFile(null);

    capTersegel.textContent = "TERSEGEL";
    capTersegel.className = "cap-stempel cap-hijau cap-miring cap-muncul";

    createSection.classList.add("tersembunyi");
    resultSection.classList.remove("tersembunyi");
  } catch (err) {
    showError(err instanceof Error ? err.message : "Gagal mengenkripsi pesan. Coba lagi.");
  } finally {
    submitBtn.disabled = false;
    submitBtn.textContent = "Segel dan buat link";
  }
});

copyLinkBtn.addEventListener("click", () => {
  copyTextWithFeedback(generatedLinkEl.value, copyLinkBtn, "Salin link");
});

copyTokenBtn.addEventListener("click", () => {
  copyTextWithFeedback(generatedTokenEl.value, copyTokenBtn, "Salin token");
});

inlineStatusBtn.addEventListener("click", async () => {
  if (!lastSecretId || !lastDeleteToken) return;
  inlineStatusBox.classList.remove("tersembunyi");
  inlineStatusBox.textContent = "Memeriksa status…";

  try {
    const resp = await fetch(`/api/secrets/${encodeURIComponent(lastSecretId)}/status`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ delete_token: lastDeleteToken }),
    });
    const data = await resp.json().catch(() => ({}));
    if (!resp.ok) {
      inlineStatusBox.textContent = data.error || "Gagal memeriksa status link.";
      return;
    }
    const labelMap = {
      active: "AKTIF — belum dibuka penerima.",
      opened: `DIBUKA pukul ${formatUnixTime(data.opened_at)}.`,
      revoked: "DICABUT oleh pengirim.",
      expired: "KEDALUWARSA — masa berlaku habis.",
    };
    inlineStatusBox.textContent = labelMap[data.status] || data.status;
  } catch {
    inlineStatusBox.textContent = "Gagal menghubungi server. Periksa koneksi Anda.";
  }
});

inlineRevokeBtn.addEventListener("click", () => {
  if (!lastSecretId || !lastDeleteToken) return;
  if (typeof inlineRevokeDialog.showModal === "function") {
    inlineRevokeDialog.showModal();
  }
});

inlineRevokeCancel.addEventListener("click", () => {
  inlineRevokeDialog.close();
});

inlineRevokeConfirm.addEventListener("click", async () => {
  inlineRevokeDialog.close();
  if (!lastSecretId || !lastDeleteToken) return;

  inlineRevokeBtn.disabled = true;
  inlineStatusBox.classList.remove("tersembunyi");
  inlineStatusBox.textContent = "Mencabut link…";

  try {
    const resp = await fetch(`/api/secrets/${encodeURIComponent(lastSecretId)}`, {
      method: "DELETE",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ delete_token: lastDeleteToken }),
    });
    const data = await resp.json().catch(() => ({}));
    if (!resp.ok) {
      inlineStatusBox.textContent = data.error || "Gagal mencabut link.";
      inlineRevokeBtn.disabled = false;
      return;
    }
    capTersegel.textContent = "DICABUT";
    capTersegel.className = "cap-stempel cap-merah cap-miring";
    inlineStatusBox.textContent = "Link dicabut dan data terenkripsi telah dihapus dari server.";
  } catch {
    inlineStatusBox.textContent = "Gagal menghubungi server. Periksa koneksi Anda.";
    inlineRevokeBtn.disabled = false;
  }
});

createAnotherBtn.addEventListener("click", () => {
  lastSecretId = "";
  lastDeleteToken = "";
  generatedLinkEl.value = "";
  generatedTokenEl.value = "";
  resultSection.classList.add("tersembunyi");
  createSection.classList.remove("tersembunyi");
  switchMode("text");
});
