/**
 * Heuristic cookie categorizer with easily extensible rule definitions.
 * Session/Auth rules (including platform-specific cookies for Facebook, Instagram,
 * Google/YouTube, TikTok, X, GitHub, LinkedIn, Reddit, and Shopee) are evaluated
 * FIRST so authentication cookies are never mistakenly classified as Tracking.
 */
import { getRegistrableDomain } from "./utils.js";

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
 *  - matchMode: "any" (default) | "all" (requires both namePatterns & domainPatterns to match)
 *  - thirdPartyOnly: boolean (only matches when pageDomain is provided and registrable domain differs)
 *  - valuePattern: RegExp matched against cookie.value
 */
export const CATEGORY_RULES = Object.freeze([
  // 1. Platform-specific authentication & session cookies (require domain + name match)
  {
    id: "session-platform-meta",
    category: "session",
    matchMode: "all",
    reason: "Cookie phiên đăng nhập / bảo mật của Facebook / Meta.",
    domainPatterns: [/(^|\.)(facebook|messenger|meta|threads)\.(com|net)$/i],
    namePatterns: [/^(c_user|xs|i_user|datr|sb|spin|pl|m_page_voice|checkpoint|dbln|ps_l|ps_n|oo|presence)$/i]
  },
  {
    id: "session-platform-instagram",
    category: "session",
    matchMode: "all",
    reason: "Cookie phiên đăng nhập / bảo mật của Instagram.",
    domainPatterns: [/(^|\.)instagram\.com$/i],
    namePatterns: [/^(sessionid|ds_user_id|csrftoken|mid|ig_did|ig_nrcb|rur|datr|shbid|shbts|ps_l|ps_n)$/i]
  },
  {
    id: "session-platform-google",
    category: "session",
    matchMode: "all",
    reason: "Cookie xác thực của Google / YouTube.",
    domainPatterns: [/(^|\.)(google|youtube)\.[a-z.]+$/i],
    namePatterns: [
      /^(SID|HSID|SSID|APISID|SAPISID|SIDCC|LOGIN_INFO|OSID|LSID)$/,
      /^__Secure-(1PSID|3PSID|1PAPISID|3PAPISID|1PSIDTS|3PSIDTS|1PSIDCC|3PSIDCC|OSID)$/
    ]
  },
  {
    id: "session-platform-tiktok",
    category: "session",
    matchMode: "all",
    reason: "Cookie phiên đăng nhập của TikTok.",
    domainPatterns: [/(^|\.)tiktok\.com$/i],
    namePatterns: [
      /^(sessionid|sessionid_ss|sid_tt|uid_tt|uid_tt_ss|sid_guard|sid_ucp_v1|ssid_ucp_v1|passport_csrf_token|passport_csrf_token_default|ttwid|odin_tt|cmpl_token)$/i
    ]
  },
  {
    id: "session-platform-x",
    category: "session",
    matchMode: "all",
    reason: "Cookie phiên đăng nhập của X / Twitter.",
    domainPatterns: [/(^|\.)(x|twitter)\.com$/i],
    namePatterns: [/^(auth_token|ct0|twid|kdt|att)$/i]
  },
  {
    id: "session-platform-github",
    category: "session",
    matchMode: "all",
    reason: "Cookie phiên đăng nhập của GitHub.",
    domainPatterns: [/(^|\.)github\.com$/i],
    namePatterns: [/^(user_session|__Host-user_session_same_site|logged_in|dotcom_user|_gh_sess)$/i]
  },
  {
    id: "session-platform-linkedin",
    category: "session",
    matchMode: "all",
    reason: "Cookie phiên đăng nhập của LinkedIn.",
    domainPatterns: [/(^|\.)linkedin\.com$/i],
    namePatterns: [/^(li_at|JSESSIONID|liap|bscookie)$/i]
  },
  {
    id: "session-platform-reddit",
    category: "session",
    matchMode: "all",
    reason: "Cookie phiên đăng nhập của Reddit.",
    domainPatterns: [/(^|\.)reddit\.com$/i],
    namePatterns: [/^(reddit_session|token_v2|loid)$/i]
  },
  {
    id: "session-platform-shopee",
    category: "session",
    matchMode: "all",
    reason: "Cookie phiên đăng nhập của Shopee.",
    domainPatterns: [/(^|\.)shopee\.[a-z.]+$/i],
    namePatterns: [/^(SPC_EC|SPC_ST|SPC_SI|SPC_U|SPC_R_T_ID|SPC_T_ID|SPC_F)$/i]
  },

  // 2. General session/auth names & JWT detection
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

  // 3. Known tracking cookie names (always tracking even first-party)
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

  // 4. Dedicated ad/analytics domains (always tracking)
  {
    id: "tracking-ad-domains",
    category: "tracking",
    reason: "Domain thuộc nhóm dịch vụ phân tích hoặc mạng quảng cáo phổ biến.",
    domainPatterns: [
      /(^|\.)doubleclick\.net$/i,
      /(^|\.)google-analytics\.com$/i,
      /(^|\.)googletagmanager\.com$/i,
      /(^|\.)googlesyndication\.com$/i,
      /(^|\.)googleadservices\.com$/i,
      /(^|\.)clarity\.ms$/i,
      /(^|\.)hotjar\.com$/i,
      /(^|\.)adsrvr\.org$/i,
      /(^|\.)criteo\.com$/i,
      /(^|\.)taboola\.com$/i,
      /(^|\.)outbrain\.com$/i,
      /(^|\.)mixpanel\.com$/i,
      /(^|\.)segment\.com$/i,
      /(^|\.)amplitude\.com$/i
    ]
  },

  // 5. Social platform domains only treated as tracking when third-party
  {
    id: "tracking-third-party-social-domains",
    category: "tracking",
    thirdPartyOnly: true,
    reason: "Cookie mạng xã hội bên thứ ba (thường dùng cho theo dõi liên trang).",
    domainPatterns: [
      /(^|\.)facebook\.com$/i,
      /(^|\.)instagram\.com$/i,
      /(^|\.)tiktok\.com$/i,
      /(^|\.)bing\.com$/i,
      /(^|\.)linkedin\.com$/i,
      /(^|\.)twitter\.com$/i,
      /(^|\.)x\.com$/i
    ]
  },

  // 6. Preferences (including Meta viewport/dpr cookies)
  {
    id: "preferences-platform-meta",
    category: "preferences",
    matchMode: "all",
    reason: "Cookie kích thước màn hình / hiển thị của Meta.",
    domainPatterns: [/(^|\.)(facebook|instagram|messenger)\.(com|net)$/i],
    namePatterns: [/^(wd|dpr|locale)$/i]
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

function isThirdPartyCookie(cookieDomain, pageDomain) {
  if (!pageDomain || !cookieDomain) return false;
  const cookieReg = getRegistrableDomain(cookieDomain);
  const pageReg = getRegistrableDomain(pageDomain);
  return Boolean(cookieReg && pageReg && cookieReg !== pageReg);
}

function matchesRule(cookie, rule, pageDomain) {
  const name = String(cookie?.name ?? "");
  const domain = String(cookie?.domain ?? "").replace(/^\.+/, "");
  const value = String(cookie?.value ?? "");

  if (rule.thirdPartyOnly && !isThirdPartyCookie(domain, pageDomain)) {
    return false;
  }

  const hasName = Array.isArray(rule.namePatterns) && rule.namePatterns.length > 0;
  const hasDomain = Array.isArray(rule.domainPatterns) && rule.domainPatterns.length > 0;
  const nameHit = hasName && rule.namePatterns.some((re) => re.test(name));
  const domainHit = hasDomain && rule.domainPatterns.some((re) => re.test(domain));
  const valueHit = rule.valuePattern instanceof RegExp && value.length >= 32 && rule.valuePattern.test(value);

  if (rule.matchMode === "all") {
    return (!hasName || nameHit) && (!hasDomain || domainHit) && (hasName || hasDomain);
  }

  return nameHit || domainHit || valueHit;
}

function parseOptions(optionsOrRules) {
  if (Array.isArray(optionsOrRules)) {
    return { rules: optionsOrRules, pageDomain: "" };
  }
  return {
    rules: Array.isArray(optionsOrRules?.rules) ? optionsOrRules.rules : CATEGORY_RULES,
    pageDomain: typeof optionsOrRules?.pageDomain === "string" ? optionsOrRules.pageDomain : ""
  };
}

/**
 * Categorizes a single cookie using heuristic rules.
 * Accepts either a rules array (legacy) or `{ pageDomain, rules }`.
 *
 * @param {{ name?: string, domain?: string, value?: string }} cookie
 * @param {Array<object> | { pageDomain?: string, rules?: Array<object> }} [optionsOrRules=CATEGORY_RULES]
 * @returns {{ category: string, label: string, shortLabel: string, matchedRuleId: string|null, reason: string }}
 */
export function categorizeCookie(cookie, optionsOrRules = CATEGORY_RULES) {
  const { rules, pageDomain } = parseOptions(optionsOrRules);

  for (const rule of rules) {
    if (matchesRule(cookie, rule, pageDomain)) {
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
 * @param {Array<object> | { pageDomain?: string, rules?: Array<object> }} [optionsOrRules=CATEGORY_RULES]
 * @returns {{ groups: Record<string, Array<object>>, counts: Record<string, number>, total: number }}
 */
export function groupCookiesByCategory(cookies, optionsOrRules = CATEGORY_RULES) {
  const groups = {
    session: [],
    tracking: [],
    preferences: [],
    other: []
  };

  for (const cookie of cookies || []) {
    const info = cookie.categoryInfo ?? categorizeCookie(cookie, optionsOrRules);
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
