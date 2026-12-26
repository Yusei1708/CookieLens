/**
 * Security flag evaluator and scorer for browser cookies.
 * Audits: secure, httpOnly, sameSite, expirationDate, hostOnly/domain, path,
 * plus RFC 6265bis __Secure- / __Host- prefix requirements.
 */
import { formatExpiration, formatSameSite, normalizeCookiePath } from "./utils.js";

export const SECURITY_LEVELS = Object.freeze({
  ok: Object.freeze({ id: "ok", label: "Ổn", priority: 0 }),
  warn: Object.freeze({ id: "warn", label: "Lưu ý", priority: 1 }),
  critical: Object.freeze({ id: "critical", label: "Thiếu cờ quan trọng", priority: 2 })
});

const ONE_YEAR_SECONDS = 365 * 86400;
const CSRF_NAME_PATTERN = /(^|[._-])(csrf|xsrf|verificationtoken)([._-]|$)|(csrf|xsrf)$/i;

/**
 * Evaluates a cookie's security attributes and returns a score (0-100),
 * level ("ok" | "warn" | "critical"), Vietnamese findings, and normalized attributes.
 *
 * @param {object} cookie
 * @param {{ pageProtocol?: string, category?: string, nowMs?: number }} [options]
 * @returns {{
 *   level: "ok" | "warn" | "critical",
 *   label: string,
 *   score: number,
 *   summary: string,
 *   issues: Array<{ severity: "warn" | "critical", code: string, message: string }>,
 *   attributes: object
 * }}
 */
export function evaluateCookieSecurity(
  cookie,
  { pageProtocol = "https:", category = "other", nowMs = Date.now() } = {}
) {
  const issues = [];
  const name = String(cookie?.name ?? "");
  const domain = String(cookie?.domain ?? "");
  const path = normalizeCookiePath(cookie?.path);
  const secure = Boolean(cookie?.secure);
  const httpOnly = Boolean(cookie?.httpOnly);
  const hostOnly = Boolean(cookie?.hostOnly);
  const sameSite = cookie?.sameSite || "unspecified";
  const isHttps = pageProtocol === "https:";
  const isSessionCategory = category === "session";
  const isCsrfLike = CSRF_NAME_PATTERN.test(name);
  const nowSec = nowMs / 1000;

  // 1. SameSite=None without Secure is invalid/unsafe in modern browsers
  if (sameSite === "no_restriction" && !secure) {
    issues.push({
      severity: "critical",
      code: "samesite-none-insecure",
      message: "SameSite=None nhưng thiếu cờ Secure — trình duyệt sẽ chặn hoặc gửi không an toàn."
    });
  }

  // 2. Session/Auth specific checks
  if (isSessionCategory) {
    if (!httpOnly) {
      if (isCsrfLike) {
        issues.push({
          severity: "warn",
          code: "csrf-readable",
          message: "Token chống CSRF không bật HttpOnly (thường để JavaScript đọc theo mô hình double-submit)."
        });
      } else {
        issues.push({
          severity: "critical",
          code: "session-no-httponly",
          message: "Cookie phiên đăng nhập thiếu cờ HttpOnly — có thể bị đọc qua JavaScript nếu xảy ra XSS."
        });
      }
    }

    if (isHttps && !secure) {
      issues.push({
        severity: "critical",
        code: "session-no-secure",
        message: "Cookie phiên đăng nhập thiếu cờ Secure trên trang HTTPS — có nguy cơ lộ qua kết nối HTTP."
      });
    }

    if (!hostOnly) {
      issues.push({
        severity: "warn",
        code: "session-wide-domain",
        message: `Cookie phiên mở rộng cho toàn bộ tên miền con (${domain}) thay vì chỉ host hiện tại.`
      });
    }

    if (sameSite === "no_restriction" && secure) {
      issues.push({
        severity: "warn",
        code: "session-samesite-none",
        message: "Cookie phiên đặt SameSite=None — sẽ được gửi kèm yêu cầu liên trang (cross-site)."
      });
    }
  } else if (isHttps && !secure) {
    // 3. Non-session cookie missing Secure on HTTPS
    issues.push({
      severity: "warn",
      code: "no-secure-https",
      message: "Cookie không phải phiên nhưng thiếu cờ Secure trên trang HTTPS."
    });
  }

  // 4. Unspecified SameSite
  if (sameSite === "unspecified") {
    issues.push({
      severity: "warn",
      code: "samesite-unspecified",
      message: "Thuộc tính SameSite đang để mặc định (Unspecified), phụ thuộc hành vi trình duyệt."
    });
  }

  // 5. Long expiration (> 1 year)
  let lifetimeDays = null;
  if (
    !cookie?.session &&
    typeof cookie?.expirationDate === "number" &&
    Number.isFinite(cookie.expirationDate)
  ) {
    const remainingSec = cookie.expirationDate - nowSec;
    if (remainingSec > ONE_YEAR_SECONDS) {
      lifetimeDays = Math.round(remainingSec / 86400);
      issues.push({
        severity: "warn",
        code: "long-expiration",
        message: `Cookie tồn tại dài ngày (hơn 1 năm: khoảng ${lifetimeDays} ngày).`
      });
    }
  }

  // 6. RFC 6265bis cookie prefix checks
  if (name.startsWith("__Secure-") && !secure) {
    issues.push({
      severity: "critical",
      code: "prefix-secure-violation",
      message: "Tiền tố __Secure- bắt buộc phải bật cờ Secure."
    });
  }

  if (name.startsWith("__Host-") && (!secure || !hostOnly || path !== "/")) {
    issues.push({
      severity: "critical",
      code: "prefix-host-violation",
      message: "Tiền tố __Host- bắt buộc bật Secure, giới hạn HostOnly và đặt Path=\"/\"."
    });
  }

  const criticalCount = issues.filter((item) => item.severity === "critical").length;
  const warnCount = issues.filter((item) => item.severity === "warn").length;

  let level = "ok";
  if (criticalCount > 0) {
    level = "critical";
  } else if (warnCount > 0) {
    level = "warn";
  }

  const score = Math.max(0, Math.min(100, 100 - criticalCount * 35 - warnCount * 12));

  let summary = "Cấu hình cờ bảo mật hợp lý.";
  if (criticalCount > 0) {
    summary = `Phát hiện ${criticalCount} vấn đề nghiêm trọng${warnCount > 0 ? ` và ${warnCount} lưu ý` : ""}.`;
  } else if (warnCount > 0) {
    summary = `Có ${warnCount} lưu ý nên rà soát thêm.`;
  }

  return {
    level,
    label: SECURITY_LEVELS[level].label,
    score,
    summary,
    issues,
    attributes: {
      secure,
      httpOnly,
      sameSite,
      sameSiteLabel: formatSameSite(sameSite),
      hostOnly,
      domain,
      path,
      isSessionCookie: Boolean(cookie?.session || !cookie?.expirationDate),
      expirationLabel: formatExpiration(cookie, nowMs),
      lifetimeDays
    }
  };
}

/**
 * Summarizes security evaluation counts and average score across a list of entries.
 *
 * @param {Array<{ security?: object } | object>} evaluatedItems
 * @returns {{ total: number, ok: number, warn: number, critical: number, averageScore: number }}
 */
export function summarizeSecurity(evaluatedItems) {
  const list = evaluatedItems || [];
  let ok = 0;
  let warn = 0;
  let critical = 0;
  let scoreSum = 0;

  for (const item of list) {
    const sec = item.security ?? item;
    if (sec.level === "critical") critical++;
    else if (sec.level === "warn") warn++;
    else ok++;
    scoreSum += typeof sec.score === "number" ? sec.score : 100;
  }

  return {
    total: list.length,
    ok,
    warn,
    critical,
    averageScore: list.length > 0 ? Math.round(scoreSum / list.length) : 100
  };
}
