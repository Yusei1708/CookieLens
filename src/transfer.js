/**
 * Session bundle formatter & multi-format cookie paste parser.
 * Enables copying a site's cookies together with its URL and pasting them
 * (CookieLens session bundle, backup JSON, plain JSON array, Netscape cookies.txt,
 * or HTTP Cookie header string) to restore cookies and open the target webpage directly.
 */
import {
  inspectTabUrl,
  normalizeCookieDomain,
  normalizeCookiePath,
  normalizePartitionKey,
  normalizeTargetUrlInput
} from "./utils.js";
import { BACKUP_FORMAT, serializeCookieForBackup } from "./crypto.js";

export const SESSION_BUNDLE_FORMAT = "cookielens-session";
export const SESSION_BUNDLE_VERSION = 1;

const VALID_SAME_SITE = new Set(["no_restriction", "lax", "strict", "unspecified"]);
const HTTP_ONLY_PREFIX = "#HttpOnly_";

function validateHttpUrl(candidate) {
  if (!candidate || typeof candidate !== "string") return "";
  const normalized = normalizeTargetUrlInput(candidate);
  const info = inspectTabUrl(normalized);
  return info.supported ? info.url.href : "";
}

function normalizeImportedCookie(item, fallbackHost = "") {
  if (!item || typeof item !== "object") {
    throw new Error("Dữ liệu cookie dán vào không hợp lệ.");
  }
  const name = typeof item.name === "string" ? item.name.trim() : "";
  if (!name) {
    throw new Error("Phát hiện cookie bị thiếu tên (name).");
  }

  let domain = typeof item.domain === "string" ? item.domain.trim() : "";
  let hostOnly = item.hostOnly !== undefined ? Boolean(item.hostOnly) : !domain.startsWith(".");

  if (!domain && fallbackHost) {
    domain = fallbackHost;
    hostOnly = true;
  }
  if (!domain) {
    throw new Error(`Cookie "${name}" thiếu tên miền (domain). Hãy nhập URL trang web đích.`);
  }

  const rawSameSite = typeof item.sameSite === "string" ? item.sameSite.toLowerCase() : "unspecified";
  const mappedSameSite =
    rawSameSite === "none" ? "no_restriction" : VALID_SAME_SITE.has(rawSameSite) ? rawSameSite : "unspecified";

  const expCandidate =
    typeof item.expirationDate === "number"
      ? item.expirationDate
      : typeof item.expires === "number"
        ? item.expires
        : undefined;
  const hasExp = typeof expCandidate === "number" && Number.isFinite(expCandidate) && expCandidate > 0;
  const isSession = item.session === true || !hasExp;

  const normalized = {
    name,
    value: String(item.value ?? ""),
    domain,
    path: normalizeCookiePath(item.path),
    secure: Boolean(item.secure),
    httpOnly: Boolean(item.httpOnly),
    sameSite: mappedSameSite,
    hostOnly,
    session: isSession
  };

  if (!isSession && hasExp) {
    normalized.expirationDate = expCandidate;
  }

  const pk = normalizePartitionKey(item.partitionKey);
  if (pk) {
    normalized.partitionKey = pk;
  }

  return normalized;
}

/**
 * Formats cookies along with their target page URL into a compact 1-line JSON session
 * bundle so single-line inputs and chat apps do not truncate or break the payload.
 *
 * @param {{ url: string, origin?: string, cookies: Array<object>, copiedAt?: string }} options
 * @returns {string}
 */
export function formatCookiesAsSessionBundle({
  url,
  origin,
  cookies,
  copiedAt = new Date().toISOString()
}) {
  const safeUrl = validateHttpUrl(url);
  if (!safeUrl) {
    throw new Error("URL trang web không hợp lệ để tạo gói phiên CookieLens.");
  }
  const parsedUrl = new URL(safeUrl);
  const safeOrigin = validateHttpUrl(origin) ? new URL(validateHttpUrl(origin)).origin : parsedUrl.origin;
  const serialized = (cookies || []).map(serializeCookieForBackup);

  const bundle = {
    format: SESSION_BUNDLE_FORMAT,
    version: SESSION_BUNDLE_VERSION,
    url: safeUrl,
    origin: safeOrigin,
    copiedAt,
    count: serialized.length,
    cookies: serialized
  };

  return JSON.stringify(bundle);
}

/**
 * Infers a sensible target HTTP/HTTPS URL from a cookie array when the pasted
 * format does not include an explicit URL or origin.
 *
 * @param {Array<object>} cookies
 * @returns {string}
 */
export function inferTargetUrlFromCookies(cookies) {
  if (!Array.isArray(cookies) || cookies.length === 0) return "";

  const stats = new Map();
  for (const cookie of cookies) {
    const bare = normalizeCookieDomain(cookie?.domain).toLowerCase();
    if (!bare) continue;
    if (!stats.has(bare)) {
      stats.set(bare, { count: 0, hostOnlyCount: 0, hasSecure: false, hasInsecure: false });
    }
    const entry = stats.get(bare);
    entry.count++;
    if (cookie.hostOnly) entry.hostOnlyCount++;
    if (cookie.secure) entry.hasSecure = true;
    else entry.hasInsecure = true;
  }

  if (stats.size === 0) return "";

  const sorted = Array.from(stats.entries()).sort((a, b) => {
    const aHasHost = a[1].hostOnlyCount > 0 ? 1 : 0;
    const bHasHost = b[1].hostOnlyCount > 0 ? 1 : 0;
    if (aHasHost !== bHasHost) return bHasHost - aHasHost;
    return b[1].count - a[1].count;
  });

  const [bestDomain, info] = sorted[0];
  const isLocal = bestDomain === "localhost" || bestDomain === "127.0.0.1";
  const scheme = info.hasSecure ? "https://" : isLocal && info.hasInsecure ? "http://" : "https://";
  const candidate = `${scheme}${bestDomain}/`;
  return validateHttpUrl(candidate);
}

function parseNetscapeText(text) {
  const lines = text.split(/\r?\n/);
  const cookies = [];

  for (const rawLine of lines) {
    let line = rawLine.trim();
    if (!line) continue;

    let httpOnly = false;
    if (line.startsWith(HTTP_ONLY_PREFIX)) {
      httpOnly = true;
      line = line.slice(HTTP_ONLY_PREFIX.length);
    } else if (line.startsWith("#")) {
      continue;
    }

    const cols = line.split("\t");
    if (cols.length < 7) continue;

    const [domainRaw, includeSubdomainsRaw, pathRaw, secureRaw, expRaw, nameRaw, ...valueParts] = cols;
    const name = nameRaw.trim();
    const domain = domainRaw.trim();
    if (!name || !domain) continue;

    const hostOnly = includeSubdomainsRaw.trim().toUpperCase() !== "TRUE";
    const secure = secureRaw.trim().toUpperCase() === "TRUE";
    const expNum = Number(expRaw.trim());
    const isPersistent = Number.isFinite(expNum) && expNum > 0;
    const entry = {
      name,
      value: valueParts.join("\t"),
      domain,
      path: normalizeCookiePath(pathRaw.trim()),
      secure,
      httpOnly,
      sameSite: "unspecified",
      hostOnly,
      session: !isPersistent
    };
    if (isPersistent) {
      entry.expirationDate = expNum;
    }
    cookies.push(entry);
  }

  return cookies;
}

function looksLikeNetscape(text) {
  if (/^#\s*Netscape\s+HTTP\s+Cookie\s+File/im.test(text)) return true;
  const nonComment = text
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter((line) => line && (!line.startsWith("#") || line.startsWith(HTTP_ONLY_PREFIX)));
  return nonComment.length > 0 && nonComment.some((line) => line.split("\t").length >= 7);
}

function parseHeaderString(text, fallbackUrl) {
  let cleaned = text.trim();
  if (/^cookie\s*:/i.test(cleaned)) {
    cleaned = cleaned.replace(/^cookie\s*:/i, "").trim();
  }
  if (!cleaned) {
    throw new Error("Chuỗi Cookie header trống hoặc không hợp lệ.");
  }

  const fallbackInfo = fallbackUrl ? inspectTabUrl(fallbackUrl) : { supported: false };
  const hasValidTarget = Boolean(fallbackInfo.supported);
  const parts = cleaned.split(";");
  const cookies = [];

  for (const part of parts) {
    const trimmed = part.trim();
    if (!trimmed) continue;
    const eqIdx = trimmed.indexOf("=");
    if (eqIdx <= 0) continue;
    const name = trimmed.slice(0, eqIdx).trim();
    const value = trimmed.slice(eqIdx + 1).trim();
    if (!name) continue;

    if (hasValidTarget) {
      cookies.push({
        name,
        value,
        domain: fallbackInfo.hostname,
        path: "/",
        secure: fallbackInfo.protocol === "https:",
        httpOnly: false,
        sameSite: "lax",
        hostOnly: true,
        session: true
      });
    } else {
      cookies.push({
        name,
        value,
        domain: "",
        path: "/",
        secure: true,
        httpOnly: false,
        sameSite: "lax",
        hostOnly: true,
        session: true
      });
    }
  }

  if (cookies.length === 0) {
    throw new Error("Không nhận diện được cặp name=value cookie hợp lệ nào.");
  }

  return {
    format: "header",
    formatLabel: "HTTP Cookie Header",
    targetUrl: hasValidTarget ? fallbackInfo.url.href : "",
    cookies,
    needsTargetUrl: !hasValidTarget
  };
}

function stripCodeFences(rawText) {
  let text = String(rawText ?? "").trim();
  const fencedMatch = text.match(/^```(?:[a-zA-Z0-9_-]+)?\s*\n([\s\S]*?)\n```$/);
  if (fencedMatch) {
    return fencedMatch[1].trim();
  }
  if (text.startsWith("`") && text.endsWith("`") && text.length >= 2) {
    text = text.slice(1, -1).trim();
  }
  return text;
}

function extractLeadingUrlLine(text) {
  const match = text.match(/^([^\r\n]+)\r?\n([\s\S]+)$/);
  if (!match) return null;
  let firstLine = match[1].trim();
  const rest = match[2].trim();
  if (!firstLine || !rest) return null;
  if (/^url\s*:\s*/i.test(firstLine)) {
    firstLine = firstLine.replace(/^url\s*:\s*/i, "").trim();
  }
  const normalizedUrl = normalizeTargetUrlInput(firstLine);
  if (firstLine.includes("=") && !firstLine.includes("://")) return null;
  const info = inspectTabUrl(normalizedUrl);
  if (!info.supported) return null;
  return { url: info.url.href, rest };
}

/**
 * Returns true if the text appears to be cookie data (not a plain webpage URL).
 * Used by popup.js to auto-route accidental pastes into the cookie input box.
 *
 * @param {string} rawText
 * @returns {boolean}
 */
export function looksLikeCookiePayload(rawText) {
  const text = stripCodeFences(rawText);
  if (!text) return false;
  if (text.startsWith("{") || text.startsWith("[")) return true;
  if (/^#\s*Netscape\s+HTTP\s+Cookie\s+File/im.test(text)) return true;
  if (/^cookie\s*:/i.test(text)) return true;
  if (looksLikeNetscape(text)) return true;
  if (text.includes(";") && /[A-Za-z0-9_.-]+\s*=/.test(text) && !/^https?:\/\//i.test(text)) {
    return true;
  }
  if (extractLeadingUrlLine(text)) return true;
  return false;
}

/**
 * Automatically detects and parses pasted cookie data across 5 supported formats:
 *  1. CookieLens Session Bundle (JSON with url + cookies)
 *  2. CookieLens Backup JSON (rejects encrypted backups with clear guidance)
 *  3. Plain JSON cookie array
 *  4. Netscape HTTP Cookie File (7-column TSV, supports #HttpOnly_)
 *  5. HTTP Cookie header string (e.g. `Cookie: a=1; b=2` or `a=1; b=2`)
 * Also supports accidental code fences (```json ... ```) and combined `URL\n<cookies>` paste.
 *
 * @param {string} rawText
 * @param {string} [fallbackUrl=""]
 * @returns {{
 *   format: "cookielens-session" | "cookielens-backup" | "json" | "netscape" | "header",
 *   formatLabel: string,
 *   targetUrl: string,
 *   cookies: Array<object>,
 *   needsTargetUrl?: boolean
 * }}
 */
export function parsePastedCookies(rawText, fallbackUrl = "") {
  let text = stripCodeFences(rawText);
  if (!text) {
    throw new Error("Vui lòng dán dữ liệu cookie vào ô bên trên.");
  }

  let effectiveFallback = validateHttpUrl(fallbackUrl);
  const leading = extractLeadingUrlLine(text);
  if (leading) {
    effectiveFallback = leading.url;
    text = stripCodeFences(leading.rest);
  }

  const safeFallback = effectiveFallback;
  const fallbackHost = safeFallback ? new URL(safeFallback).hostname : "";

  // Try JSON formats first
  if (text.startsWith("{") || text.startsWith("[")) {
    let parsed;
    try {
      parsed = JSON.parse(text);
    } catch {
      throw new Error("Dữ liệu JSON không hợp lệ hoặc bị cắt thiếu.");
    }

    if (Array.isArray(parsed)) {
      if (parsed.length === 0) {
        throw new Error("Mảng JSON không chứa cookie nào.");
      }
      const cookies = parsed.map((item) => normalizeImportedCookie(item, fallbackHost));
      const targetUrl = inferTargetUrlFromCookies(cookies) || safeFallback;
      return {
        format: "json",
        formatLabel: "Mảng JSON",
        targetUrl,
        cookies,
        needsTargetUrl: !targetUrl
      };
    }

    if (parsed && typeof parsed === "object") {
      if (parsed.format === SESSION_BUNDLE_FORMAT) {
        if (parsed.version !== SESSION_BUNDLE_VERSION) {
          throw new Error(`Phiên bản gói phiên (${String(parsed.version)}) chưa được hỗ trợ.`);
        }
        if (!Array.isArray(parsed.cookies) || parsed.cookies.length === 0) {
          throw new Error("Gói phiên CookieLens không chứa cookie nào.");
        }
        const rawUrlCandidate = validateHttpUrl(parsed.url) || validateHttpUrl(parsed.origin);
        const urlHost = rawUrlCandidate ? new URL(rawUrlCandidate).hostname : fallbackHost;
        const cookies = parsed.cookies.map((item) => normalizeImportedCookie(item, urlHost));
        const targetUrl = rawUrlCandidate || inferTargetUrlFromCookies(cookies) || safeFallback;
        return {
          format: "cookielens-session",
          formatLabel: "Gói phiên CookieLens",
          targetUrl,
          cookies,
          needsTargetUrl: !targetUrl
        };
      }

      if (parsed.format === BACKUP_FORMAT) {
        if (parsed.encrypted) {
          throw new Error(
            "Đây là bản sao lưu đã mã hóa AES-GCM — hãy dùng mục 'Nhập & Khôi phục từ JSON' bên dưới để nhập mật khẩu giải mã."
          );
        }
        if (!Array.isArray(parsed.cookies) || parsed.cookies.length === 0) {
          throw new Error("Tệp sao lưu JSON không chứa cookie nào.");
        }
        const originUrl = validateHttpUrl(parsed.origin);
        const originHost = originUrl ? new URL(originUrl).hostname : fallbackHost;
        const cookies = parsed.cookies.map((item) => normalizeImportedCookie(item, originHost));
        const targetUrl = originUrl || inferTargetUrlFromCookies(cookies) || safeFallback;
        return {
          format: "cookielens-backup",
          formatLabel: "Sao lưu JSON CookieLens",
          targetUrl,
          cookies,
          needsTargetUrl: !targetUrl
        };
      }

      throw new Error("Đối tượng JSON không đúng định dạng CookieLens hoặc mảng cookie.");
    }
  }

  // Try Netscape HTTP Cookie File format
  if (looksLikeNetscape(text)) {
    const cookies = parseNetscapeText(text);
    if (cookies.length === 0) {
      throw new Error("Không đọc được dòng cookie Netscape hợp lệ nào (cần 7 cột cách nhau bởi dấu Tab).");
    }
    const targetUrl = inferTargetUrlFromCookies(cookies) || safeFallback;
    return {
      format: "netscape",
      formatLabel: "Netscape cookies.txt",
      targetUrl,
      cookies,
      needsTargetUrl: !targetUrl
    };
  }

  // Fallback: HTTP Cookie header string (`Cookie: a=1; b=2` or `a=1; b=2`)
  return parseHeaderString(text, safeFallback);
}
