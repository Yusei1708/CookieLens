/**
 * Heuristic cookie categorizer with easily extensible rule definitions.
 * Session/Auth rules are evaluated FIRST so authentication cookies are never
 * mistakenly classified as Tracking during bulk cleanup.
 */

export const CATEGORIES = Object.freeze({
  session: Object.freeze({
    id: "session",
    label: "Phiên đăng nhập",
    shortLabel: "Phiên/Auth",
    description: "Cookie xác thực, phiên làm việc và chống giả mạo CSRF."
  }),
  tracking: Object.freeze({
    id: "tracking",
    label: "Theo dõi/Quảng cáo",
    shortLabel: "Theo dõi",
    description: "Cookie phân tích hành vi, tiếp thị và đo lường quảng cáo."
  }),
  preferences: Object.freeze({
    id: "preferences",
    label: "Tùy chọn giao diện",
    shortLabel: "Tùy chọn",
    description: "Cookie lưu ngôn ngữ, giao diện, múi giờ và đồng ý cookie."
  }),
  other: Object.freeze({
    id: "other",
    label: "Chưa xác định",
    shortLabel: "Khác",
    description: "Cookie chức năng khác hoặc chưa khớp mẫu nhận diện."
  })
});

export const CATEGORY_ORDER = Object.freeze(["session", "tracking", "preferences", "other"]);

const JWT_VALUE_PATTERN = /^[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}$/;

/**
 * Extensible rule list evaluated top-to-bottom.
 * Each rule may specify:
 *  - namePatterns: Array<RegExp> matched against cookie.name
 *  - domainPatterns: Array<RegExp> matched against normalized cookie.domain
 *  - valuePattern: RegExp matched against cookie.value
 */
export const CATEGORY_RULES = Object.freeze([
  {
    id: "session-known-names",
    category: "session",
    reason: "Tên khớp mẫu cookie phiên đăng nhập hoặc xác thực phổ biến.",
    namePatterns: [
      /^connect\.sid$/i,
      /^phpsessid$/i,
      /^jsessionid$/i,
      /^asp\.net_sessionid$/i,
      /^aspsessionid/i,
      /^laravel_session$/i,
      /^(__secure-|__host-)?next-auth\./i,
      /^__session$/i,
      /^sessionid$/i,
      /^sess_?id$/i,
      /^auth_?token$/i,
      /^access_?token$/i,
      /^refresh_?token$/i,
      /^id_?token$/i,
      /^remember_?(token|me)$/i,
      /^logged_?in$/i,
      /^user_?id$/i,
      /^csrftoken$/i,
      /^xsrf-token$/i,
      /^__requestverificationtoken$/i,
      /^rack\.session$/i,
      /^ci_session$/i,
      /^wp_logged_in/i,
      /^wordpress_sec_/i,
      /^wordpress_logged_in_/i,
      /(^|[._-])(session|sess|sid|token|auth|jwt|csrf|xsrf|oauth|sso|login|phpsessid|jsessionid)([._-]|$)/i,
      /(session|token|auth|csrf|xsrf|jwt)$/i
    ]
  },
  {
    id: "session-jwt-value",
    category: "session",
    reason: "Giá trị có cấu trúc JWT (header.payload.signature).",
    valuePattern: JWT_VALUE_PATTERN
  },
  {
    id: "tracking-known-names",
    category: "tracking",
    reason: "Tên khớp mẫu cookie phân tích, theo dõi hoặc quảng cáo.",
    namePatterns: [
      /^_ga($|_)/i,
      /^_gid$/i,
      /^_gat($|_)/i,
      /^_fbp$/i,
      /^_fbc$/i,
      /^_gcl_/i,
      /^_gac_/i,
      /(^|[._-])utm([._-]|$)/i,
      /^_tt_/i,
      /^_ttp$/i,
      /^_clck$/i,
      /^_clsk$/i,
      /^_hj/i,
      /^_uet/i,
      /^_pk_/i,
      /^ajs_/i,
      /^mp_/i,
      /^_pin_unauth$/i,
      /^_scid$/i,
      /^_ym_/i,
      /^fr$/i,
      /^IDE$/,
      /^NID$/,
      /^MUID$/,
      /^_rdt_uuid$/i,
      /^hubspotutk$/i,
      /^__hstc$/i,
      /^__hssc$/i,
      /^__hssrc$/i,
      /^_mkto_trk$/i,
      /^intercom-id/i,
      /^_li_/i,
      /^__utma$/i,
      /^__utmb$/i,
      /^__utmc$/i,
      /^__utmz$/i,
      /^__utmt$/i
    ]
  },
  {
    id: "tracking-known-domains",
    category: "tracking",
    reason: "Domain thuộc nhóm dịch vụ phân tích hoặc mạng quảng cáo phổ biến.",
    domainPatterns: [
      /(^|\.)doubleclick\.net$/i,
      /(^|\.)google-analytics\.com$/i,
      /(^|\.)googletagmanager\.com$/i,
      /(^|\.)googlesyndication\.com$/i,
      /(^|\.)googleadservices\.com$/i,
      /(^|\.)facebook\.com$/i,
      /(^|\.)tiktok\.com$/i,
      /(^|\.)clarity\.ms$/i,
      /(^|\.)hotjar\.com$/i,
      /(^|\.)bing\.com$/i,
      /(^|\.)adsrvr\.org$/i,
      /(^|\.)criteo\.com$/i,
      /(^|\.)taboola\.com$/i,
      /(^|\.)outbrain\.com$/i,
      /(^|\.)mixpanel\.com$/i,
      /(^|\.)segment\.com$/i,
      /(^|\.)amplitude\.com$/i
    ]
  },
  {
    id: "preferences-known-names",
    category: "preferences",
    reason: "Tên khớp mẫu cookie lưu tùy chọn người dùng hoặc đồng ý cookie.",
    namePatterns: [
      /(^|[._-])(lang|language|locale|i18n|theme|dark[_-]?mode|color[_-]?scheme|tz|timezone|currency|consent|cookieconsent|optanon|onetrust|gdpr|ccpa|region|country|layout|sidebar|font[_-]?size|pref|prefs|preferences)([._-]|$)/i,
      /^(optanonalertboxclosed|optanonconsent|euconsent-v2|cookie_consent|cookieyes-consent)$/i
    ]
  }
]);

function matchesRule(cookie, rule) {
  const name = String(cookie?.name ?? "");
  const domain = String(cookie?.domain ?? "").replace(/^\.+/, "");
  const value = String(cookie?.value ?? "");

  if (Array.isArray(rule.namePatterns) && rule.namePatterns.some((re) => re.test(name))) {
    return true;
  }
  if (Array.isArray(rule.domainPatterns) && rule.domainPatterns.some((re) => re.test(domain))) {
    return true;
  }
  if (rule.valuePattern instanceof RegExp && value.length >= 32 && rule.valuePattern.test(value)) {
    return true;
  }
  return false;
}

/**
 * Categorizes a single cookie using heuristic rules.
 *
 * @param {{ name?: string, domain?: string, value?: string }} cookie
 * @param {Array<object>} [rules=CATEGORY_RULES]
 * @returns {{ category: string, label: string, shortLabel: string, matchedRuleId: string|null, reason: string }}
 */
export function categorizeCookie(cookie, rules = CATEGORY_RULES) {
  for (const rule of rules) {
    if (matchesRule(cookie, rule)) {
      const meta = CATEGORIES[rule.category] ?? CATEGORIES.other;
      return {
        category: meta.id,
        label: meta.label,
        shortLabel: meta.shortLabel,
        matchedRuleId: rule.id,
        reason: rule.reason
      };
    }
  }

  return {
    category: CATEGORIES.other.id,
    label: CATEGORIES.other.label,
    shortLabel: CATEGORIES.other.shortLabel,
    matchedRuleId: null,
    reason: "Chưa khớp mẫu nhận diện cụ thể."
  };
}

/**
 * Groups an array of cookies (or enriched cookie entries) by category ID.
 *
 * @param {Array<object>} cookies
 * @param {Array<object>} [rules=CATEGORY_RULES]
 * @returns {{ groups: Record<string, Array<object>>, counts: Record<string, number>, total: number }}
 */
export function groupCookiesByCategory(cookies, rules = CATEGORY_RULES) {
  const groups = {
    session: [],
    tracking: [],
    preferences: [],
    other: []
  };

  for (const cookie of cookies || []) {
    const info = cookie.categoryInfo ?? categorizeCookie(cookie, rules);
    const bucket = groups[info.category] ? info.category : "other";
    groups[bucket].push(cookie);
  }

  return {
    groups,
    counts: {
      session: groups.session.length,
      tracking: groups.tracking.length,
      preferences: groups.preferences.length,
      other: groups.other.length
    },
    total: (cookies || []).length
  };
}
