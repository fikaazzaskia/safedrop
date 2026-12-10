/**
 * Modul kriptografi sisi klien SafeDrop (Web Crypto API).
 * Semua enkripsi, pembuatan kunci, PBKDF2, verifier, dan token hapus dilakukan di browser.
 *
 * Hak cipta (c) 2026 Fika Azzaskia
 */

export const VERIFIER_PLAINTEXT = "SAFEDROP-OK";
export const PBKDF2_ITERATIONS = 600000;
export const MAX_TEXT_LENGTH = 20000;
export const MAX_FILE_BYTES = 5 * 1024 * 1024;

const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder("utf-8", { fatal: true });

/** Mengecek apakah Web Crypto API tersedia di konteks aman. */
export function isWebCryptoAvailable() {
  return Boolean(window.isSecureContext && window.crypto && window.crypto.subtle);
}

/** Mengubah Uint8Array menjadi base64 standar secara bertahap agar aman untuk file besar. */
export function bytesToBase64(bytes) {
  const chunkSize = 0x8000;
  const parts = [];
  for (let i = 0; i < bytes.length; i += chunkSize) {
    const chunk = bytes.subarray(i, i + chunkSize);
    parts.push(String.fromCharCode(...chunk));
  }
  return btoa(parts.join(""));
}

/** Mengubah string base64 standar menjadi Uint8Array. */
export function base64ToBytes(b64) {
  const binary = atob(b64);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i += 1) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes;
}

/** Mengubah Uint8Array menjadi base64url (tanpa padding) untuk fragmen URL dan token. */
export function bytesToBase64Url(bytes) {
  return bytesToBase64(bytes)
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=+$/g, "");
}

/** Mengubah base64url menjadi Uint8Array. */
export function base64UrlToBytes(b64url) {
  let b64 = b64url.replace(/-/g, "+").replace(/_/g, "/");
  const pad = b64.length % 4;
  if (pad === 2) b64 += "==";
  else if (pad === 3) b64 += "=";
  else if (pad === 1) throw new Error("Format kunci URL tidak valid.");
  return base64ToBytes(b64);
}

/** Mengubah Uint8Array menjadi string hex huruf kecil. */
export function bytesToHex(bytes) {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}

/**
 * Mengemas metadata JSON dan byte isi ke format biner:
 * [4 byte panjang header big-endian] + [header JSON UTF-8] + [byte isi]
 */
export function packPayload(meta, contentBytes) {
  const headerBytes = textEncoder.encode(JSON.stringify(meta));
  const packed = new Uint8Array(4 + headerBytes.length + contentBytes.length);
  const view = new DataView(packed.buffer);
  view.setUint32(0, headerBytes.length, false);
  packed.set(headerBytes, 4);
  packed.set(contentBytes, 4 + headerBytes.length);
  return packed;
}

/** Membongkar payload biner menjadi objek metadata dan byte isi. */
export function unpackPayload(plainBuffer) {
  const bytes = new Uint8Array(plainBuffer);
  if (bytes.length < 4) {
    throw new Error("Format payload tidak valid.");
  }
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const headerLen = view.getUint32(0, false);
  if (headerLen === 0 || 4 + headerLen > bytes.length) {
    throw new Error("Header payload rusak atau tidak lengkap.");
  }
  const headerJson = textDecoder.decode(bytes.subarray(4, 4 + headerLen));
  const meta = JSON.parse(headerJson);
  if (!meta || (meta.type !== "text" && meta.type !== "file")) {
    throw new Error("Tipe metadata rahasia tidak dikenali.");
  }
  const content = bytes.slice(4 + headerLen);
  return { meta, content };
}

/** Menghasilkan kunci AES-256-GCM acak dan representasi base64url-nya. */
export async function generateRandomAesKey() {
  const key = await crypto.subtle.generateKey(
    { name: "AES-GCM", length: 256 },
    true,
    ["encrypt", "decrypt"]
  );
  const rawBuffer = await crypto.subtle.exportKey("raw", key);
  const rawBytes = new Uint8Array(rawBuffer);
  const keyBase64Url = bytesToBase64Url(rawBytes);
  rawBytes.fill(0);
  return { key, keyBase64Url };
}

/** Mengimpor kunci AES-256-GCM dari base64url (dari fragmen URL). */
export async function importRawAesKey(keyBase64Url) {
  const rawBytes = base64UrlToBytes(keyBase64Url);
  if (rawBytes.length !== 32) {
    rawBytes.fill(0);
    throw new Error("Panjang kunci dekripsi tidak valid.");
  }
  try {
    return await crypto.subtle.importKey(
      "raw",
      rawBytes,
      { name: "AES-GCM" },
      false,
      ["decrypt"]
    );
  } finally {
    rawBytes.fill(0);
  }
}

/** Menurunkan kunci AES-256-GCM dari password memakai PBKDF2-SHA256. */
export async function deriveKeyFromPassword(password, saltBytes, iterations, usages) {
  const pwBytes = textEncoder.encode(password);
  let baseKey = null;
  try {
    baseKey = await crypto.subtle.importKey(
      "raw",
      pwBytes,
      "PBKDF2",
      false,
      ["deriveKey"]
    );
    return await crypto.subtle.deriveKey(
      {
        name: "PBKDF2",
        salt: saltBytes,
        iterations,
        hash: "SHA-256",
      },
      baseKey,
      { name: "AES-GCM", length: 256 },
      false,
      usages
    );
  } finally {
    pwBytes.fill(0);
    baseKey = null;
  }
}

/**
 * Mengenkripsi catatan teks atau file di browser dan menghasilkan:
 * - payloadForServer (siap dikirim via POST /api/secrets)
 * - fragmentKey (ditempel di #URL jika tanpa password, kosong jika pakai password)
 * - deleteToken (ditampilkan sekali ke pengirim untuk cabut/cek status)
 */
export async function encryptSecret({
  mode,
  text = "",
  fileBytes = null,
  fileName = "",
  fileMime = "application/octet-stream",
  password = "",
  ttlSeconds,
}) {
  let contentBytes;
  let meta;

  if (mode === "text") {
    contentBytes = textEncoder.encode(text);
    meta = {
      type: "text",
      name: "catatan.txt",
      mime: "text/plain;charset=utf-8",
      size: contentBytes.length,
    };
  } else {
    contentBytes = fileBytes instanceof Uint8Array ? fileBytes : new Uint8Array(fileBytes);
    meta = {
      type: "file",
      name: fileName || "file",
      mime: fileMime || "application/octet-stream",
      size: contentBytes.length,
    };
  }

  const packedPayload = packPayload(meta, contentBytes);

  let aesKey = null;
  let fragmentKey = "";
  let saltB64 = null;
  let kdfIterations = null;

  if (password) {
    const salt = crypto.getRandomValues(new Uint8Array(16));
    kdfIterations = PBKDF2_ITERATIONS;
    aesKey = await deriveKeyFromPassword(password, salt, kdfIterations, ["encrypt"]);
    saltB64 = bytesToBase64(salt);
  } else {
    const generated = await generateRandomAesKey();
    aesKey = generated.key;
    fragmentKey = generated.keyBase64Url;
  }

  // Setiap operasi enkripsi wajib memakai IV 12 byte acak yang berbeda
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ciphertextBuffer = await crypto.subtle.encrypt(
    { name: "AES-GCM", iv },
    aesKey,
    packedPayload
  );
  packedPayload.fill(0);

  // Enkripsi penanda konstan sebagai verifier sebelum data di server dihapus
  const verifierIv = crypto.getRandomValues(new Uint8Array(12));
  const verifierPlain = textEncoder.encode(VERIFIER_PLAINTEXT);
  const verifierBuffer = await crypto.subtle.encrypt(
    { name: "AES-GCM", iv: verifierIv },
    aesKey,
    verifierPlain
  );
  verifierPlain.fill(0);
  aesKey = null;

  // Buat token penghapus 32 byte acak; hanya hash SHA-256-nya yang dikirim ke server
  const deleteTokenBytes = crypto.getRandomValues(new Uint8Array(32));
  const deleteToken = bytesToBase64Url(deleteTokenBytes);
  deleteTokenBytes.fill(0);

  const tokenBytes = textEncoder.encode(deleteToken);
  const hashBuffer = await crypto.subtle.digest("SHA-256", tokenBytes);
  tokenBytes.fill(0);
  const deleteTokenHash = bytesToHex(new Uint8Array(hashBuffer));

  const ciphertextBytes = new Uint8Array(ciphertextBuffer);
  const verifierBytes = new Uint8Array(verifierBuffer);

  const payloadForServer = {
    ciphertext: bytesToBase64(ciphertextBytes),
    iv: bytesToBase64(iv),
    verifier: bytesToBase64(verifierBytes),
    verifier_iv: bytesToBase64(verifierIv),
    salt: saltB64,
    kdf_iterations: kdfIterations,
    ttl_seconds: ttlSeconds,
    delete_token_hash: deleteTokenHash,
  };

  ciphertextBytes.fill(0);
  verifierBytes.fill(0);

  return {
    payloadForServer,
    fragmentKey,
    deleteToken,
  };
}

/** Menguji apakah kunci atau password cocok dengan verifier sebelum memanggil consume. */
export async function verifyKey(aesKey, verifierB64, verifierIvB64) {
  try {
    const verifierBytes = base64ToBytes(verifierB64);
    const verifierIv = base64ToBytes(verifierIvB64);
    const plainBuffer = await crypto.subtle.decrypt(
      { name: "AES-GCM", iv: verifierIv },
      aesKey,
      verifierBytes
    );
    const text = textDecoder.decode(new Uint8Array(plainBuffer));
    return text === VERIFIER_PLAINTEXT;
  } catch {
    return false;
  }
}

/** Mendekripsi ciphertext dari server lalu membongkar metadata dan isi aslinya. */
export async function decryptPayload(aesKey, ciphertextB64, ivB64) {
  const ciphertextBytes = base64ToBytes(ciphertextB64);
  const iv = base64ToBytes(ivB64);
  const plainBuffer = await crypto.subtle.decrypt(
    { name: "AES-GCM", iv },
    aesKey,
    ciphertextBytes
  );
  ciphertextBytes.fill(0);

  const result = unpackPayload(plainBuffer);
  new Uint8Array(plainBuffer).fill(0);
  return result;
}

/** Membersihkan nama file dari karakter berbahaya dan segmen path. */
export function sanitizeFilename(rawName) {
  const base = String(rawName || "")
    .split(/[\\/]/)
    .pop() || "";
  const cleaned = base
    .replace(/[\x00-\x1f\x7f<>:"|?*]/g, "_")
    .replace(/^\.+/, "")
    .trim()
    .slice(0, 150);
  return cleaned || "unduhan-safedrop";
}
