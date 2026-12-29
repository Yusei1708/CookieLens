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

const MULTI_PART_PUBLIC_SUFFIXES = new Set([
  "co.uk", "org.uk", "ac.uk", "gov.uk",
  "com.vn", "net.vn", "org.vn", "edu.vn", "gov.vn", "ac.vn", "biz.vn", "info.vn",
  "com.au", "net.au", "org.au", "edu.au", "gov.au",
  "co.jp", "ne.jp", "or.jp", "go.jp", "ac.jp",
  "com.sg", "org.sg", "edu.sg", "gov.sg",
  "com.tw", "org.tw", "edu.tw", "gov.tw",
  "co.kr", "or.kr", "go.kr",
  "com.cn", "net.cn", "org.cn", "gov.cn", "edu.cn",
  "com.hk", "com.br", "org.br", "gov.br",
  "co.in", "org.in", "gov.in",
  "co.nz", "co.id", "com.my", "com.ph", "co.th", "com.mx", "com.tr", "co.za",
  "github.io", "pages.dev", "vercel.app", "netlify.app", "web.app", "firebaseapp.com", "appspot.com"
]);

const IPV4_PATTERN = /^\d{1,3}(\.\d{1,3}){3}$/;

/**
 * Checks whether a hostname is an IP address or localhost/single-label host.
 *
 * @param {string} hostname
 * @returns {boolean}
 */
export function isIpOrLocalhost(hostname) {
  const clean = String(hostname || "").trim().toLowerCase().replace(/^\[|\]$/g, "");
  if (!clean) return false;
  if (clean.includes(":")) return true; // IPv6
  if (IPV4_PATTERN.test(clean)) return true;
  if (!clean.includes(".")) return true; // localhost or intranet single-label host
  return false;
}

/**
 * Computes the registrable domain (eTLD+1 approximation) so wildcard origin
 * permissions like `https://*.facebook.com/*` cover `.facebook.com`,
 * `www.facebook.com`, `m.facebook.com`, etc. without matching public suffixes.
 *
 * @param {string} hostname
 * @returns {string}
 */
export function getRegistrableDomain(hostname) {
  const clean = String(hostname || "")
    .trim()
    .toLowerCase()
    .replace(/^\.+|\.+$/g, "");
  if (!clean) return "";
  if (isIpOrLocalhost(clean)) return clean;

  const parts = clean.split(".").filter(Boolean);
  if (parts.length <= 2) return parts.join(".");

  const lastTwo = parts.slice(-2).join(".");
  if (MULTI_PART_PUBLIC_SUFFIXES.has(lastTwo) && parts.length >= 3) {
    return parts.slice(-3).join(".");
  }
  return lastTwo;
}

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
 * Builds wildcard match patterns covering a site's registrable domain across
 * subdomains and both HTTP/HTTPS schemes (e.g. `https://*.facebook.com/*`
 * and `http://*.facebook.com/*`) so Chrome returns parent-domain cookies.
 *
 * @param {string|URL} urlOrString
 * @returns {Array<string>}
 */
export function buildSiteOriginPatterns(urlOrString) {
  const url = urlOrString instanceof URL ? urlOrString : new URL(String(urlOrString));
  if (url.protocol !== "http:" && url.protocol !== "https:") {
    throw new Error(`Giao thức không được hỗ trợ cho match pattern: ${url.protocol}`);
  }
  const host = url.hostname.toLowerCase();
  if (isIpOrLocalhost(host)) {
    return [`https://${host}/*`, `http://${host}/*`];
  }
  const reg = getRegistrableDomain(host);
  return [`https://*.${reg}/*`, `http://*.${reg}/*`];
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
 *   registrableDomain?: string,
 *   siteOriginPatterns?: Array<string>,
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
    registrableDomain: getRegistrableDomain(parsed.hostname),
    siteOriginPatterns: buildSiteOriginPatterns(parsed),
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
 * Normalizes a CHIPS CookiePartitionKey object, or returns undefined if unpartitioned.
 *
 * @param {object|undefined|null} partitionKey
 * @returns {{ topLevelSite: string, hasCrossSiteAncestor?: boolean } | undefined}
 */
export function normalizePartitionKey(partitionKey) {
  if (!partitionKey || typeof partitionKey !== "object") return undefined;
  const topLevelSite = typeof partitionKey.topLevelSite === "string" ? partitionKey.topLevelSite.trim() : "";
  if (!topLevelSite) return undefined;
  const normalized = { topLevelSite };
  if (partitionKey.hasCrossSiteAncestor !== undefined) {
    normalized.hasCrossSiteAncestor = Boolean(partitionKey.hasCrossSiteAncestor);
  }
  return normalized;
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
 * Builds wildcard match patterns for a cookie's registrable domain across HTTP/HTTPS.
 *
 * @param {{ domain?: string, secure?: boolean }} cookie
 * @returns {Array<string>}
 */
export function getCookieSiteOriginPatterns(cookie) {
  const host = normalizeCookieDomain(cookie?.domain).toLowerCase();
  if (!host) return [];
  const scheme = cookie && cookie.secure ? "https://" : "http://";
  if (isIpOrLocalhost(host)) {
    return [`${scheme}${host}/*`];
  }
  const reg = getRegistrableDomain(host);
  return [`https://*.${reg}/*`, `http://*.${reg}/*`];
}

/**
 * Collision-free composite identifier matching (name + domain + path + partitionKey).
 *
 * @param {{ name?: string, domain?: string, path?: string, partitionKey?: object }} cookie
 * @returns {string}
 */
export function getCookieKey(cookie) {
  const base = `${String(cookie?.name ?? "")}\u0000${String(cookie?.domain ?? "")}\u0000${normalizeCookiePath(cookie?.path)}`;
  const pk = normalizePartitionKey(cookie?.partitionKey);
  if (!pk) return base;
  return `${base}\u0000pk:${pk.topLevelSite}:${pk.hasCrossSiteAncestor ? "1" : "0"}`;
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
    const pk = normalizePartitionKey(cookie?.partitionKey);
    if (pk) {
      entry.partitionKey = pk;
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

const EXPLICIT_SCHEME_PATTERN = /^[a-zA-Z][a-zA-Z0-9+.-]*:/;
const BARE_DOMAIN_INPUT_PATTERN = /^[a-zA-Z0-9.-]+(:\d+)?(\/.*)?$/;
const NEW_TAB_URLS = new Set([
  "chrome://newtab",
  "chrome://newtab/",
  "edge://newtab",
  "edge://newtab/",
  "brave://newtab",
  "brave://newtab/",
  "about:newtab",
  "about:blank"
]);

/**
 * Normalizes user-entered target URLs by prepending https:// (or http:// for
 * localhost / 127.0.0.1) to bare domains while leaving explicit schemes intact
 * so inspectTabUrl() still rejects unsafe schemes (javascript:, chrome:, file:, ...).
 *
 * @param {string|undefined|null} rawInput
 * @returns {string}
 */
export function normalizeTargetUrlInput(rawInput) {
  const trimmed = String(rawInput ?? "").trim();
  if (!trimmed) return "";

  if (trimmed.includes("://") || EXPLICIT_SCHEME_PATTERN.test(trimmed)) {
    // Allow host:port such as "localhost:3000/app" or "127.0.0.1:8080"
    if (/^(localhost|127\.0\.0\.1):\d+(\/.*)?$/i.test(trimmed)) {
      return `http://${trimmed}`;
    }
    return trimmed;
  }

  if (BARE_DOMAIN_INPUT_PATTERN.test(trimmed)) {
    const hostPart = trimmed.split("/")[0].split(":")[0].toLowerCase();
    if (hostPart === "localhost" || hostPart === "127.0.0.1") {
      return `http://${trimmed}`;
    }
    if (hostPart.includes(".")) {
      return `https://${trimmed}`;
    }
  }

  return trimmed;
}

/**
 * Returns true if the URL represents a browser New Tab / blank page.
 *
 * @param {string|undefined|null} rawUrl
 * @returns {boolean}
 */
export function isNewTabUrl(rawUrl) {
  if (!rawUrl || typeof rawUrl !== "string") return true;
  const base = rawUrl.trim().toLowerCase().split("?")[0].split("#")[0];
  return NEW_TAB_URLS.has(base);
}


