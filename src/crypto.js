/**
 * Local JSON backup packaging and Web Crypto API encryption/decryption.
 * Uses PBKDF2 (SHA-256, 310,000 iterations, random 16-byte salt) + AES-GCM (256-bit, random 12-byte IV).
 */
import { buildCookieUrl, normalizeCookiePath, normalizePartitionKey } from "./utils.js";

export const BACKUP_FORMAT = "cookielens-backup";
export const BACKUP_VERSION = 1;
export const PBKDF2_ITERATIONS = 310000;
export const SALT_BYTES = 16;
export const IV_BYTES = 12;

const MIN_ITERATIONS = 1000;
const MAX_ITERATIONS = 2000000;
const VALID_SAME_SITE = new Set(["no_restriction", "lax", "strict", "unspecified"]);

const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder("utf-8", { fatal: true });

function getSubtleCrypto() {
  if (!globalThis.crypto || !globalThis.crypto.subtle) {
    throw new Error("Trình duyệt không hỗ trợ Web Crypto API.");
  }
  return globalThis.crypto.subtle;
}

function bytesToBase64(bytes) {
  let binary = "";
  const chunkSize = 0x8000;
  for (let i = 0; i < bytes.length; i += chunkSize) {
    const slice = bytes.subarray(i, i + chunkSize);
    binary += String.fromCharCode(...slice);
  }
  return btoa(binary);
}

function base64ToBytes(b64) {
  if (typeof b64 !== "string" || !b64) {
    throw new Error("Dữ liệu Base64 trong tệp sao lưu không hợp lệ.");
  }
  const binary = atob(b64);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes;
}

async function deriveAesKey(password, salt, iterations, usages) {
  const subtle = getSubtleCrypto();
  const baseKey = await subtle.importKey(
    "raw",
    textEncoder.encode(password),
    "PBKDF2",
    false,
    ["deriveKey"]
  );
  return subtle.deriveKey(
    {
      name: "PBKDF2",
      salt,
      iterations,
      hash: "SHA-256"
    },
    baseKey,
    {
      name: "AES-GCM",
      length: 256
    },
    false,
    usages
  );
}

/**
 * Strips runtime-only fields from a cookie before writing to backup JSON.
 *
 * @param {object} cookie
 * @returns {object}
 */
export function serializeCookieForBackup(cookie) {
  const entry = {
    name: String(cookie?.name ?? ""),
    value: String(cookie?.value ?? ""),
    domain: String(cookie?.domain ?? ""),
    path: normalizeCookiePath(cookie?.path),
    secure: Boolean(cookie?.secure),
    httpOnly: Boolean(cookie?.httpOnly),
    sameSite: VALID_SAME_SITE.has(cookie?.sameSite) ? cookie.sameSite : "unspecified",
    hostOnly: Boolean(cookie?.hostOnly),
    session: Boolean(cookie?.session || !cookie?.expirationDate)
  };

  if (
    !entry.session &&
    typeof cookie?.expirationDate === "number" &&
    Number.isFinite(cookie.expirationDate)
  ) {
    entry.expirationDate = cookie.expirationDate;
  }

  const pk = normalizePartitionKey(cookie?.partitionKey);
  if (pk) {
    entry.partitionKey = pk;
  }

  return entry;
}

/**
 * Creates a plaintext backup JSON payload.
 *
 * @param {{ origin: string, cookies: Array<object>, exportedAt?: string }} options
 * @returns {object}
 */
export function createBackupPayload({
  origin,
  cookies,
  exportedAt = new Date().toISOString()
}) {
  const serialized = (cookies || []).map(serializeCookieForBackup);
  return {
    format: BACKUP_FORMAT,
    version: BACKUP_VERSION,
    encrypted: false,
    warning: "Tệp sao lưu cookie cục bộ — KHÔNG chia sẻ cho người khác vì có thể chứa phiên đăng nhập.",
    exportedAt,
    origin: String(origin || ""),
    count: serialized.length,
    cookies: serialized
  };
}

/**
 * Encrypts a backup payload using PBKDF2-SHA256 + AES-GCM-256.
 *
 * @param {object} payload
 * @param {string} password
 * @param {{ iterations?: number }} [options]
 * @returns {Promise<object>}
 */
export async function encryptBackup(payload, password, { iterations = PBKDF2_ITERATIONS } = {}) {
  if (typeof password !== "string" || password.length === 0) {
    throw new Error("Vui lòng nhập mật khẩu để mã hóa tệp sao lưu.");
  }
  if (!Number.isInteger(iterations) || iterations < MIN_ITERATIONS || iterations > MAX_ITERATIONS) {
    throw new Error("Số vòng lặp PBKDF2 không hợp lệ.");
  }

  const subtle = getSubtleCrypto();
  const salt = globalThis.crypto.getRandomValues(new Uint8Array(SALT_BYTES));
  const iv = globalThis.crypto.getRandomValues(new Uint8Array(IV_BYTES));
  const key = await deriveAesKey(password, salt, iterations, ["encrypt"]);

  const plaintext = textEncoder.encode(JSON.stringify(payload));
  const cipherBuffer = await subtle.encrypt({ name: "AES-GCM", iv }, key, plaintext);

  return {
    format: BACKUP_FORMAT,
    version: BACKUP_VERSION,
    encrypted: true,
    warning: "Tệp sao lưu cookie đã mã hóa bằng PBKDF2-SHA256 + AES-GCM-256.",
    exportedAt: payload.exportedAt || new Date().toISOString(),
    origin: payload.origin || "",
    kdf: {
      name: "PBKDF2",
      hash: "SHA-256",
      iterations,
      salt: bytesToBase64(salt)
    },
    cipher: {
      name: "AES-GCM",
      iv: bytesToBase64(iv)
    },
    ciphertext: bytesToBase64(new Uint8Array(cipherBuffer))
  };
}

function validateCookieArray(cookies) {
  if (!Array.isArray(cookies)) {
    throw new Error("Danh sách cookie trong tệp sao lưu không hợp lệ.");
  }
  return cookies.map((item) => {
    if (!item || typeof item !== "object" || typeof item.name !== "string" || typeof item.domain !== "string") {
      throw new Error("Tệp sao lưu chứa mục cookie thiếu tên hoặc domain.");
    }
    return serializeCookieForBackup(item);
  });
}

/**
 * Decrypts an encrypted CookieLens backup object using the provided password.
 *
 * @param {object} encryptedDoc
 * @param {string} password
 * @returns {Promise<object>}
 */
export async function decryptBackup(encryptedDoc, password) {
  if (typeof password !== "string" || password.length === 0) {
    throw new Error("Vui lòng nhập mật khẩu để giải mã tệp sao lưu.");
  }
  if (!encryptedDoc || encryptedDoc.format !== BACKUP_FORMAT || encryptedDoc.version !== BACKUP_VERSION) {
    throw new Error("Định dạng hoặc phiên bản tệp sao lưu không được hỗ trợ.");
  }
  if (!encryptedDoc.encrypted || !encryptedDoc.kdf || !encryptedDoc.cipher || !encryptedDoc.ciphertext) {
    throw new Error("Tệp mã hóa thiếu thông tin metadata cần thiết (salt/iv/ciphertext).");
  }

  const { kdf, cipher } = encryptedDoc;
  if (kdf.name !== "PBKDF2" || kdf.hash !== "SHA-256" || cipher.name !== "AES-GCM") {
    throw new Error("Thuật toán mã hóa trong tệp không được hỗ trợ.");
  }
  if (!Number.isInteger(kdf.iterations) || kdf.iterations < MIN_ITERATIONS || kdf.iterations > MAX_ITERATIONS) {
    throw new Error("Tham số số vòng lặp PBKDF2 không an toàn hoặc không hợp lệ.");
  }

  try {
    const subtle = getSubtleCrypto();
    const salt = base64ToBytes(kdf.salt);
    const iv = base64ToBytes(cipher.iv);
    const ciphertext = base64ToBytes(encryptedDoc.ciphertext);
    const key = await deriveAesKey(password, salt, kdf.iterations, ["decrypt"]);
    const plainBuffer = await subtle.decrypt({ name: "AES-GCM", iv }, key, ciphertext);
    const parsed = JSON.parse(textDecoder.decode(new Uint8Array(plainBuffer)));
    const cookies = validateCookieArray(parsed.cookies);
    return {
      ...parsed,
      cookies,
      count: cookies.length
    };
  } catch {
    throw new Error("Không thể giải mã tệp. Mật khẩu không đúng hoặc tệp đã bị thay đổi.");
  }
}

/**
 * Parses and validates an imported backup JSON string.
 *
 * @param {string} jsonText
 * @returns {{ encrypted: boolean, doc: object }}
 */
export function parseBackupFile(jsonText) {
  let parsed;
  try {
    parsed = JSON.parse(String(jsonText || ""));
  } catch {
    throw new Error("Tệp JSON không hợp lệ hoặc bị hỏng.");
  }

  if (Array.isArray(parsed)) {
    const cookies = validateCookieArray(parsed);
    return {
      encrypted: false,
      doc: createBackupPayload({ origin: "", cookies })
    };
  }

  if (!parsed || typeof parsed !== "object") {
    throw new Error("Cấu trúc tệp sao lưu không hợp lệ.");
  }

  if (parsed.format !== BACKUP_FORMAT) {
    throw new Error("Tệp này không phải bản sao lưu CookieLens hợp lệ.");
  }
  if (parsed.version !== BACKUP_VERSION) {
    throw new Error(`Phiên bản tệp sao lưu (${String(parsed.version)}) chưa được hỗ trợ.`);
  }

  if (parsed.encrypted) {
    if (!parsed.kdf || !parsed.cipher || !parsed.ciphertext) {
      throw new Error("Tệp sao lưu mã hóa thiếu metadata kdf/cipher/ciphertext.");
    }
    return { encrypted: true, doc: parsed };
  }

  const cookies = validateCookieArray(parsed.cookies);
  return {
    encrypted: false,
    doc: {
      ...parsed,
      cookies,
      count: cookies.length
    }
  };
}

/**
 * Converts a backup cookie entry into details suitable for chrome.cookies.set().
 * Omits `domain` when hostOnly is true so Chrome keeps it as a host-only cookie.
 *
 * @param {object} cookie
 * @param {string} [storeId]
 * @param {number} [nowMs=Date.now()]
 * @returns {{ expired: true } | { expired: false, details: object }}
 */
export function buildSetCookieDetails(cookie, storeId, nowMs = Date.now()) {
  const nowSec = nowMs / 1000;
  const isPersistent =
    !cookie.session &&
    typeof cookie.expirationDate === "number" &&
    Number.isFinite(cookie.expirationDate);

  if (isPersistent && cookie.expirationDate <= nowSec) {
    return { expired: true };
  }

  const isHostPrefix = typeof cookie.name === "string" && cookie.name.startsWith("__Host-");
  const secure = isHostPrefix ? true : Boolean(cookie.secure);
  const path = isHostPrefix ? "/" : normalizeCookiePath(cookie.path);

  const details = {
    url: buildCookieUrl({ ...cookie, secure, path }),
    name: cookie.name,
    value: cookie.value,
    path,
    secure,
    httpOnly: Boolean(cookie.httpOnly)
  };

  if (VALID_SAME_SITE.has(cookie.sameSite)) {
    // Chrome rejects SameSite=None without Secure; downgrade safely to unspecified
    details.sameSite = cookie.sameSite === "no_restriction" && !secure ? "unspecified" : cookie.sameSite;
  }

  // Critical: only pass domain for domain cookies; hostOnly and __Host- cookies must omit domain
  if (!isHostPrefix && !cookie.hostOnly && cookie.domain) {
    details.domain = cookie.domain;
  }

  if (isPersistent) {
    details.expirationDate = cookie.expirationDate;
  }

  const pk = normalizePartitionKey(cookie.partitionKey);
  if (pk) {
    details.partitionKey = pk;
  }

  if (storeId !== undefined && storeId !== null) {
    details.storeId = String(storeId);
  }

  return { expired: false, details };
}
