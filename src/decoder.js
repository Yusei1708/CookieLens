/**
 * Safe, depth-limited cookie value decoder.
 * Supports URL-decoding, Base64 / Base64URL (strict UTF-8), JWT inspection,
 * and JSON pretty-printing without freezing the popup UI on large values.
 */

export const MAX_DECODE_DEPTH = 4;
export const MAX_INPUT_LENGTH = 65536;

const URL_ENCODED_PATTERN = /%[0-9A-Fa-f]{2}/;
const BASE64_PATTERN = /^[A-Za-z0-9+/=_-]+$/;
const HEX_ONLY_PATTERN = /^[0-9A-Fa-f]+$/;
const PLAIN_ALPHA_PATTERN = /^[A-Za-z]+$/;
const JWT_PATTERN = /^[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*$/;
const utf8Decoder = new TextDecoder("utf-8", { fatal: true });

/**
 * Decodes a Base64 or Base64URL string into raw bytes, or returns null if invalid.
 *
 * @param {string} input
 * @returns {{ bytes: Uint8Array, variant: "Base64" | "Base64URL" } | null}
 */
function base64ToBytes(input) {
  const compact = input.trim();
  if (!compact || !BASE64_PATTERN.test(compact)) return null;

  const isUrlVariant =
    compact.includes("-") ||
    compact.includes("_") ||
    (!compact.includes("=") && compact.length % 4 !== 0);
  if (!isUrlVariant && compact.includes("=") && !/=+$/.test(compact)) {
    return null;
  }

  let normalized = compact.replace(/-/g, "+").replace(/_/g, "/");
  const unpaddedLen = normalized.replace(/=+$/, "").length;
  if (unpaddedLen % 4 === 1) return null;

  const padNeeded = (4 - (normalized.length % 4)) % 4;
  normalized += "=".repeat(padNeeded);

  try {
    const binary = atob(normalized);
    const bytes = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i++) {
      bytes[i] = binary.charCodeAt(i);
    }
    return { bytes, variant: isUrlVariant ? "Base64URL" : "Base64" };
  } catch {
    return null;
  }
}

function isMostlyPrintableUtf8(text) {
  if (!text || text.length === 0) return false;
  let printable = 0;
  let total = 0;

  for (const ch of text) {
    const code = ch.codePointAt(0);
    total++;
    // Reject hard ASCII control chars (except tab, LF, CR)
    if (
      (code >= 0x00 && code <= 0x08) ||
      (code >= 0x0e && code <= 0x1f) ||
      code === 0x7f
    ) {
      return false;
    }
    if (code >= 0x20 || code === 0x09 || code === 0x0a || code === 0x0d) {
      printable++;
    }
  }

  return total > 0 && printable / total >= 0.9;
}

function looksStructuredText(text) {
  const trimmed = text.trim();
  if (!trimmed) return false;
  if (trimmed.startsWith("{") || trimmed.startsWith("[")) {
    try {
      const parsed = JSON.parse(trimmed);
      return parsed !== null && typeof parsed === "object";
    } catch {
      return false;
    }
  }
  if (/^https?:\/\/\S+$/i.test(trimmed)) return true;
  if (trimmed.includes("=") || trimmed.includes(":") || trimmed.includes(" ") || trimmed.includes(";") || trimmed.includes("&")) {
    return true;
  }
  return false;
}

function tryUrlDecode(str) {
  if (!URL_ENCODED_PATTERN.test(str)) return null;
  try {
    const decoded = decodeURIComponent(str);
    if (decoded !== str) {
      return { value: decoded, step: "URL-decode" };
    }
  } catch {
    return null;
  }
  return null;
}

function tryJwtDecode(str) {
  const trimmed = str.trim();
  if (!JWT_PATTERN.test(trimmed)) return null;
  const parts = trimmed.split(".");
  if (parts.length !== 3) return null;

  const headerBytes = base64ToBytes(parts[0]);
  const payloadBytes = base64ToBytes(parts[1]);
  if (!headerBytes || !payloadBytes) return null;

  try {
    const header = JSON.parse(utf8Decoder.decode(headerBytes.bytes));
    const payload = JSON.parse(utf8Decoder.decode(payloadBytes.bytes));
    if (!header || typeof header !== "object" || !payload || typeof payload !== "object") {
      return null;
    }
    const output = JSON.stringify(
      {
        header,
        payload,
        signature: parts[2] || "(trống)",
        _note: "Chỉ giải mã cục bộ — không xác thực chữ ký JWT."
      },
      null,
      2
    );
    return { value: output, step: "JWT", isJwt: true, isJson: true };
  } catch {
    return null;
  }
}

function tryFormatJson(str) {
  const trimmed = str.trim();
  if (!(trimmed.startsWith("{") || trimmed.startsWith("["))) return null;
  try {
    const parsed = JSON.parse(trimmed);
    if (parsed === null || typeof parsed !== "object") return null;
    const formatted = JSON.stringify(parsed, null, 2);
    return { value: formatted, step: "JSON", isJson: true };
  } catch {
    return null;
  }
}

function tryBase64Decode(str) {
  const trimmed = str.trim();
  const unpaddedLen = trimmed.replace(/=+$/, "").length;
  if (unpaddedLen < 8) return null;
  if (HEX_ONLY_PATTERN.test(trimmed)) return null;

  const decodedBytes = base64ToBytes(trimmed);
  if (!decodedBytes) return null;

  let text;
  try {
    text = utf8Decoder.decode(decodedBytes.bytes);
  } catch {
    return null;
  }

  if (!isMostlyPrintableUtf8(text)) return null;

  const hasPadding = trimmed.endsWith("=");
  const hasUrlChars = decodedBytes.variant === "Base64URL";
  const hasMixedBase64Chars = /[+/]/.test(trimmed) || (/[a-z]/.test(trimmed) && /[A-Z]/.test(trimmed) && /\d/.test(trimmed));

  // Avoid false positives on ordinary alphabetic words or weak tokens unless clearly structured.
  if (PLAIN_ALPHA_PATTERN.test(trimmed) && !looksStructuredText(text)) {
    return null;
  }
  if (!hasPadding && !hasUrlChars && !hasMixedBase64Chars && !looksStructuredText(text)) {
    return null;
  }

  // Re-encode check helps reject ambiguous encodings
  if (text === trimmed) return null;

  return { value: text, step: decodedBytes.variant };
}

/**
 * Attempts to decode a cookie value through a bounded pipeline of decoders.
 *
 * @param {string} rawValue
 * @param {{ maxDepth?: number, maxLength?: number }} [options]
 * @returns {{
 *   raw: string,
 *   decoded: string,
 *   changed: boolean,
 *   steps: Array<string>,
 *   isJson: boolean,
 *   isJwt: boolean,
 *   truncated: boolean,
 *   note: string | null
 * }}
 */
export function decodeCookieValue(
  rawValue,
  { maxDepth = MAX_DECODE_DEPTH, maxLength = MAX_INPUT_LENGTH } = {}
) {
  const raw = String(rawValue ?? "");
  if (!raw) {
    return {
      raw,
      decoded: raw,
      changed: false,
      steps: [],
      isJson: false,
      isJwt: false,
      truncated: false,
      note: null
    };
  }

  if (raw.length > maxLength) {
    return {
      raw,
      decoded: raw,
      changed: false,
      steps: [],
      isJson: false,
      isJwt: false,
      truncated: true,
      note: `Giá trị quá dài (${raw.length} ký tự) — bỏ qua tự động giải mã để giữ giao diện mượt.`
    };
  }

  let current = raw;
  const steps = [];
  let isJson = false;
  let isJwt = false;
  let changed = false;

  for (let depth = 0; depth < maxDepth; depth++) {
    const urlRes = tryUrlDecode(current);
    if (urlRes) {
      current = urlRes.value;
      steps.push(urlRes.step);
      changed = true;
      continue;
    }

    const jwtRes = tryJwtDecode(current);
    if (jwtRes) {
      current = jwtRes.value;
      steps.push(jwtRes.step);
      isJwt = true;
      isJson = true;
      changed = true;
      break;
    }

    if (!isJson) {
      const jsonRes = tryFormatJson(current);
      if (jsonRes) {
        current = jsonRes.value;
        steps.push(jsonRes.step);
        isJson = true;
        changed = true;
        break;
      }
    }

    const b64Res = tryBase64Decode(current);
    if (b64Res) {
      current = b64Res.value;
      steps.push(b64Res.step);
      changed = true;
      continue;
    }

    break;
  }

  return {
    raw,
    decoded: current,
    changed,
    steps,
    isJson,
    isJwt,
    truncated: false,
    note: isJwt
      ? "Đã tách header & payload JWT cục bộ (không xác thực chữ ký)."
      : null
  };
}
