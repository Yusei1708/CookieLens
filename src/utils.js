/**
 * URL, cookie key, and formatting utilities shared across CookieLens modules.
 */

const RESTRICTED_SCHEMES = new Set([
  "chrome:",
  "chrome-extension:",
  "edge:",
  "brave:",
  "opera:",
  "vivaldi:",
  "about:",
  "file:",
  "view-source:",
  "devtools:",
  "data:",
  "blob:",
  "javascript:"
]);

const SAME_SITE_LABELS = {
  no_restriction: "None",
  lax: "Lax",
  strict: "Strict",
  unspecified: "Mặc định (Unspecified)"
};

const utf8Encoder = new TextEncoder();

/**
 * Normalizes a URL or URL string into a Chrome optional_host_permissions match pattern
 * without port numbers (Chrome rejects ports in permissions.contains/request).
 *
 * @param {string|URL} urlOrString
 * @returns {string}
 */
export function buildOriginPattern(urlOrString) {
  const url = urlOrString instanceof URL ? urlOrString : new URL(String(urlOrString));
  if (url.protocol !== "http:" && url.protocol !== "https:") {
    throw new Error(`Giao thức không được hỗ trợ cho match pattern: ${url.protocol}`);
  }
  return `${url.protocol}//${url.hostname}/*`;
}

/**
 * Inspects an active tab URL and reports whether CookieLens can inspect its cookies.
 *
 * @param {string|undefined|null} rawUrl
 * @returns {{
 *   supported: boolean,
 *   reason?: string,
 *   url?: URL,
 *   origin?: string,
 *   originPattern?: string,
 *   protocol?: string,
 *   hostname?: string
 * }}
 */
export function inspectTabUrl(rawUrl) {
  if (!rawUrl || typeof rawUrl !== "string") {
    return {
      supported: false,
      reason: "Tab hiện tại chưa có địa chỉ HTTP/HTTPS hợp lệ (ví dụ: tab mới)."
    };
  }

  let parsed;
  try {
    parsed = new URL(rawUrl);
  } catch {
    return {
      supported: false,
      reason: "Không thể phân tích địa chỉ của tab hiện tại."
    };
  }

  if (RESTRICTED_SCHEMES.has(parsed.protocol)) {
    return {
      supported: false,
      reason: `Trình duyệt hạn chế đọc cookie trên trang nội bộ (${parsed.protocol}//).`
    };
  }

  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    return {
      supported: false,
      reason: `CookieLens chỉ hỗ trợ trang web HTTP hoặc HTTPS (hiện tại: ${parsed.protocol}).`
    };
  }

  const host = parsed.hostname.toLowerCase();
  if (
    host === "chromewebstore.google.com" ||
    (host === "chrome.google.com" && parsed.pathname.startsWith("/webstore"))
  ) {
    return {
      supported: false,
      reason: "Chrome bảo vệ Chrome Web Store và không cho phép tiện ích truy cập cookie tại đây."
    };
  }

  if (!host) {
    return {
      supported: false,
      reason: "Địa chỉ tab hiện tại thiếu tên miền hợp lệ."
    };
  }

  return {
    supported: true,
    url: parsed,
    origin: parsed.origin,
    originPattern: buildOriginPattern(parsed),
    protocol: parsed.protocol,
    hostname: parsed.hostname
  };
}

/**
 * Strips leading dots from a cookie domain string.
 *
 * @param {string} domain
 * @returns {string}
 */
export function normalizeCookieDomain(domain) {
  return String(domain || "").replace(/^\.+/, "");
}

/**
 * Normalizes a cookie path so it always starts with "/".
 *
 * @param {string|undefined|null} cookiePath
 * @returns {string}
 */
export function normalizeCookiePath(cookiePath) {
  const value = String(cookiePath || "/");
  return value.startsWith("/") ? value : `/${value}`;
}

/**
 * Constructs the exact URL expected by chrome.cookies.remove / chrome.cookies.set.
 *
 * @param {{ domain?: string, path?: string, secure?: boolean }} cookie
 * @returns {string}
 */
export function buildCookieUrl(cookie) {
  const scheme = cookie && cookie.secure ? "https://" : "http://";
  const host = normalizeCookieDomain(cookie?.domain);
  const cookiePath = normalizeCookiePath(cookie?.path);
  return `${scheme}${host}${cookiePath}`;
}

/**
 * Builds the origin match pattern required to mutate a specific cookie.
 *
 * @param {{ domain?: string, secure?: boolean }} cookie
 * @returns {string}
 */
export function getCookieOriginPattern(cookie) {
  const scheme = cookie && cookie.secure ? "https://" : "http://";
  const host = normalizeCookieDomain(cookie?.domain);
  return `${scheme}${host}/*`;
}

/**
 * Collision-free composite identifier matching (name + domain + path).
 *
 * @param {{ name?: string, domain?: string, path?: string }} cookie
 * @returns {string}
 */
export function getCookieKey(cookie) {
  return `${String(cookie?.name ?? "")}\u0000${String(cookie?.domain ?? "")}\u0000${normalizeCookiePath(cookie?.path)}`;
}

/**
 * Formats Chrome's sameSite enum into a readable label.
 *
 * @param {string|undefined|null} sameSite
 * @returns {string}
 */
export function formatSameSite(sameSite) {
  if (!sameSite) return SAME_SITE_LABELS.unspecified;
  return SAME_SITE_LABELS[sameSite] ?? String(sameSite);
}

/**
 * Formats a cookie expiration timestamp in Vietnamese.
 *
 * @param {{ session?: boolean, expirationDate?: number|null }} cookie
 * @param {number} [nowMs=Date.now()]
 * @returns {string}
 */
export function formatExpiration(cookie, nowMs = Date.now()) {
  if (!cookie || cookie.session || typeof cookie.expirationDate !== "number" || !Number.isFinite(cookie.expirationDate)) {
    return "Phiên (đóng trình duyệt)";
  }

  const expMs = cookie.expirationDate * 1000;
  const diffSec = Math.round((expMs - nowMs) / 1000);
  if (diffSec <= 0) {
    return "Đã hết hạn";
  }

  const dateText = formatDateTime(expMs);
  if (diffSec < 3600) {
    const mins = Math.max(1, Math.round(diffSec / 60));
    return `Còn ${mins} phút (${dateText})`;
  }
  if (diffSec < 86400) {
    const hours = Math.round(diffSec / 3600);
    return `Còn ${hours} giờ (${dateText})`;
  }
  const days = Math.round(diffSec / 86400);
  if (days >= 365) {
    const years = (days / 365).toFixed(1).replace(/\.0$/, "");
    return `Còn ~${years} năm (${dateText})`;
  }
  return `Còn ${days} ngày (${dateText})`;
}

/**
 * Formats a timestamp (ms or ISO string) into HH:MM:SS DD/MM/YYYY.
 *
 * @param {number|string|Date} value
 * @returns {string}
 */
export function formatDateTime(value) {
  const date = value instanceof Date ? value : new Date(value);
  if (Number.isNaN(date.getTime())) return "Không rõ";
  const pad = (n) => String(n).padStart(2, "0");
  return `${pad(date.getHours())}:${pad(date.getMinutes())}:${pad(date.getSeconds())} ${pad(date.getDate())}/${pad(date.getMonth() + 1)}/${date.getFullYear()}`;
}

/**
 * Computes UTF-8 byte length of a cookie's name and value.
 *
 * @param {{ name?: string, value?: string }} cookie
 * @returns {number}
 */
export function getCookieSizeBytes(cookie) {
  return utf8Encoder.encode(`${String(cookie?.name ?? "")}${String(cookie?.value ?? "")}`).length;
}

/**
 * Formats a byte count cleanly.
 *
 * @param {number} bytes
 * @returns {string}
 */
export function formatBytes(bytes) {
  if (!Number.isFinite(bytes) || bytes < 0) return "0 B";
  if (bytes < 1024) return `${bytes} B`;
  return `${(bytes / 1024).toFixed(1)} KB`;
}

function sanitizeNetscapeField(value) {
  return String(value ?? "").replace(/[\r\n\t]+/g, " ");
}

/**
 * Formats a single cookie as `name=value`.
 *
 * @param {{ name?: string, value?: string }} cookie
 * @returns {string}
 */
export function formatCookiePair(cookie) {
  return `${String(cookie?.name ?? "")}=${String(cookie?.value ?? "")}`;
}

/**
 * Formats a list of cookies as an HTTP Cookie request header value (`a=1; b=2`).
 *
 * @param {Array<{ name?: string, value?: string }>} cookies
 * @returns {string}
 */
export function formatCookiesAsHeader(cookies) {
  if (!Array.isArray(cookies)) return "";
  return cookies
    .filter((cookie) => cookie && typeof cookie.name === "string" && cookie.name.length > 0)
    .map(formatCookiePair)
    .join("; ");
}

/**
 * Formats a list of cookies as clean pretty-printed JSON.
 *
 * @param {Array<object>} cookies
 * @returns {string}
 */
export function formatCookiesAsJson(cookies) {
  const list = Array.isArray(cookies) ? cookies : [];
  const cleaned = list.map((cookie) => {
    const isSession = Boolean(cookie?.session || !cookie?.expirationDate);
    const entry = {
      name: String(cookie?.name ?? ""),
      value: String(cookie?.value ?? ""),
      domain: String(cookie?.domain ?? ""),
      path: normalizeCookiePath(cookie?.path),
      secure: Boolean(cookie?.secure),
      httpOnly: Boolean(cookie?.httpOnly),
      sameSite: cookie?.sameSite || "unspecified",
      hostOnly: Boolean(cookie?.hostOnly),
      session: isSession
    };
    if (!isSession && typeof cookie?.expirationDate === "number" && Number.isFinite(cookie.expirationDate)) {
      entry.expirationDate = cookie.expirationDate;
    }
    return entry;
  });
  return JSON.stringify(cleaned, null, 2);
}

/**
 * Formats a list of cookies in standard 7-column Netscape HTTP Cookie File format.
 *
 * @param {Array<object>} cookies
 * @returns {string}
 */
export function formatCookiesAsNetscape(cookies) {
  const lines = [
    "# Netscape HTTP Cookie File",
    "# Generated locally by CookieLens"
  ];
  const list = Array.isArray(cookies) ? cookies : [];

  for (const cookie of list) {
    if (!cookie || typeof cookie.name !== "string" || cookie.name.length === 0) continue;
    const hostOnly = Boolean(cookie.hostOnly);
    const rawDomain = sanitizeNetscapeField(cookie.domain);
    const bareDomain = rawDomain.replace(/^\.+/, "");
    const domain = hostOnly ? bareDomain : (bareDomain ? `.${bareDomain}` : "");
    const includeSubdomains = hostOnly ? "FALSE" : "TRUE";
    const path = sanitizeNetscapeField(normalizeCookiePath(cookie.path));
    const secure = cookie.secure ? "TRUE" : "FALSE";
    const isPersistent =
      !cookie.session &&
      typeof cookie.expirationDate === "number" &&
      Number.isFinite(cookie.expirationDate);
    const expiration = isPersistent ? String(Math.floor(cookie.expirationDate)) : "0";
    const name = sanitizeNetscapeField(cookie.name);
    const value = sanitizeNetscapeField(cookie.value);

    lines.push([domain, includeSubdomains, path, secure, expiration, name, value].join("\t"));
  }

  return lines.join("\n");
}

