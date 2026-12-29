import {
  buildCookieUrl,
  buildSiteOriginPatterns,
  formatBytes,
  formatCookiePair,
  formatCookiesAsHeader,
  formatCookiesAsJson,
  formatCookiesAsNetscape,
  formatDateTime,
  getCookieKey,
  getCookieSiteOriginPatterns,
  getCookieSizeBytes,
  inspectTabUrl,
  isIpOrLocalhost,
  isNewTabUrl,
  normalizePartitionKey,
  normalizeTargetUrlInput
} from "./src/utils.js";
import { CATEGORIES, CATEGORY_ORDER, categorizeCookie, groupCookiesByCategory } from "./src/categorizer.js";
import { evaluateCookieSecurity, summarizeSecurity } from "./src/security.js";
import { decodeCookieValue } from "./src/decoder.js";
import { clearSnapshot, diffSnapshots, loadSnapshot, saveSnapshot } from "./src/diff.js";
import {
  buildSetCookieDetails,
  createBackupPayload,
  decryptBackup,
  encryptBackup,
  parseBackupFile
} from "./src/crypto.js";
import { formatCookiesAsSessionBundle, looksLikeCookiePayload, parsePastedCookies } from "./src/transfer.js";

const state = {
  tab: null,
  tabInfo: null,
  storeId: "0",
  isIncognito: false,
  rawCookies: [],
  entries: [],
  grouped: { groups: { session: [], tracking: [], preferences: [], other: [] }, counts: { session: 0, tracking: 0, preferences: 0, other: 0 }, total: 0 },
  activeTab: "overview",
  filterCategory: "all",
  searchQuery: "",
  readScope: "domain",
  sortMode: "category",
  copyScope: "all",
  lastNonPastePanel: "main",
  hasClipboardRead: false,
  pasteParsed: null,
  pasteTargetUrlTouched: false,
  pasteMissingOrigins: [],
  pastePermChecking: false,
  pasteCheckSeq: 0,
  editingCookie: null,
  expandedKey: null,
  viewModes: new Map(), // cookieKey -> "raw" | "decoded"
  snapshot: null,
  lastDiff: null,
  pendingImport: null, // { encrypted: boolean, doc: object, fileName: string }
  toastTimer: null,
  confirmAction: null
};

const dom = {
  activeOrigin: document.getElementById("active-origin"),
  incognitoBadge: document.getElementById("incognito-badge"),
  btnRefresh: document.getElementById("btn-refresh"),

  panelLoading: document.getElementById("panel-loading"),
  panelUnsupported: document.getElementById("panel-unsupported"),
  unsupportedReason: document.getElementById("unsupported-reason"),
  btnOpenPasteFromUnsupported: document.getElementById("btn-open-paste-from-unsupported"),
  panelPermission: document.getElementById("panel-permission"),
  permissionOriginBox: document.getElementById("permission-origin-box"),
  btnRequestPermission: document.getElementById("btn-request-permission"),
  btnOpenPasteFromPermission: document.getElementById("btn-open-paste-from-permission"),
  permissionStatus: document.getElementById("permission-status"),
  panelPaste: document.getElementById("panel-paste"),
  btnPasteBack: document.getElementById("btn-paste-back"),
  pasteStandaloneNote: document.getElementById("paste-standalone-note"),
  standalonePasteHost: document.getElementById("standalone-paste-host"),
  panelMain: document.getElementById("panel-main"),

  tabButtons: Array.from(document.querySelectorAll(".tab-btn")),
  tabPanels: {
    overview: document.getElementById("tab-overview"),
    diff: document.getElementById("tab-diff"),
    tools: document.getElementById("tab-tools")
  },
  tabCountTotal: document.getElementById("tab-count-total"),
  snapshotDot: document.getElementById("snapshot-dot"),

  summaryAvgScore: document.getElementById("summary-avg-score"),
  summaryOk: document.getElementById("summary-ok"),
  summaryWarn: document.getElementById("summary-warn"),
  summaryCritical: document.getElementById("summary-critical"),
  searchInput: document.getElementById("search-input"),
  btnClearSearch: document.getElementById("btn-clear-search"),
  readScope: document.getElementById("read-scope"),
  sortMode: document.getElementById("sort-mode"),
  btnAddCookie: document.getElementById("btn-add-cookie"),
  filterPills: document.getElementById("filter-pills"),
  quickCopyCount: document.getElementById("quick-copy-count"),
  btnQuickCopySession: document.getElementById("btn-quick-copy-session"),
  btnQuickCopyHeader: document.getElementById("btn-quick-copy-header"),
  btnQuickCopyJson: document.getElementById("btn-quick-copy-json"),
  btnQuickCopyNetscape: document.getElementById("btn-quick-copy-netscape"),
  cookieList: document.getElementById("cookie-list"),

  snapshotStatusText: document.getElementById("snapshot-status-text"),
  btnCaptureSnapshot: document.getElementById("btn-capture-snapshot"),
  btnCompareSnapshot: document.getElementById("btn-compare-snapshot"),
  btnClearSnapshot: document.getElementById("btn-clear-snapshot"),
  diffResults: document.getElementById("diff-results"),

  copyScope: document.getElementById("copy-scope"),
  copyScopeCount: document.getElementById("copy-scope-count"),
  btnCopySession: document.getElementById("btn-copy-session"),
  btnCopyHeader: document.getElementById("btn-copy-header"),
  btnCopyJson: document.getElementById("btn-copy-json"),
  btnCopyNetscape: document.getElementById("btn-copy-netscape"),

  toolsPasteHost: document.getElementById("tools-paste-host"),
  pasteSessionCard: document.getElementById("paste-session-card"),
  pasteDetectedBadge: document.getElementById("paste-detected-badge"),
  pasteCookieInput: document.getElementById("paste-cookie-input"),
  pasteTargetUrl: document.getElementById("paste-target-url"),
  pasteOpenNewTab: document.getElementById("paste-open-new-tab"),
  pasteClearExisting: document.getElementById("paste-clear-existing"),
  pastePermHint: document.getElementById("paste-perm-hint"),
  btnPasteClipboard: document.getElementById("btn-paste-clipboard"),
  btnPasteClear: document.getElementById("btn-paste-clear"),
  btnApplyAndOpen: document.getElementById("btn-apply-and-open"),
  pasteResult: document.getElementById("paste-result"),

  btnCleanTracking: document.getElementById("btn-clean-tracking"),
  btnCleanPreferences: document.getElementById("btn-clean-preferences"),
  btnCleanOther: document.getElementById("btn-clean-other"),
  btnCleanSession: document.getElementById("btn-clean-session"),
  countCleanTracking: document.getElementById("count-clean-tracking"),
  countCleanPreferences: document.getElementById("count-clean-preferences"),
  countCleanOther: document.getElementById("count-clean-other"),
  countCleanSession: document.getElementById("count-clean-session"),

  exportPassword: document.getElementById("export-password"),
  btnToggleExportPw: document.getElementById("btn-toggle-export-pw"),
  btnExportJson: document.getElementById("btn-export-json"),

  importFile: document.getElementById("import-file"),
  importFileInfo: document.getElementById("import-file-info"),
  importPasswordWrap: document.getElementById("import-password-wrap"),
  importPassword: document.getElementById("import-password"),
  btnToggleImportPw: document.getElementById("btn-toggle-import-pw"),
  btnImportJson: document.getElementById("btn-import-json"),
  importResult: document.getElementById("import-result"),

  editorModal: document.getElementById("cookie-editor-modal"),
  editorTitle: document.getElementById("editor-title"),
  editorForm: document.getElementById("editor-form"),
  editorName: document.getElementById("editor-name"),
  editorValue: document.getElementById("editor-value"),
  editorDomain: document.getElementById("editor-domain"),
  editorPath: document.getElementById("editor-path"),
  editorSameSite: document.getElementById("editor-same-site"),
  editorSecure: document.getElementById("editor-secure"),
  editorHttpOnly: document.getElementById("editor-httponly"),
  editorHostOnly: document.getElementById("editor-hostonly"),
  editorSession: document.getElementById("editor-session"),
  editorExpiryWrap: document.getElementById("editor-expiry-wrap"),
  editorExpiry: document.getElementById("editor-expiry"),
  editorError: document.getElementById("editor-error"),
  editorCancel: document.getElementById("editor-cancel"),
  editorSave: document.getElementById("editor-save"),

  confirmModal: document.getElementById("confirm-modal"),
  confirmTitle: document.getElementById("confirm-title"),
  confirmMessage: document.getElementById("confirm-message"),
  confirmCancel: document.getElementById("confirm-cancel"),
  confirmOk: document.getElementById("confirm-ok"),

  toast: document.getElementById("toast")
};

/**
 * XSS-safe DOM element builder using createElement and textContent only.
 */
function el(tag, options = {}, children = []) {
  const node = document.createElement(tag);
  if (options.className) node.className = options.className;
  if (options.text !== undefined && options.text !== null) {
    node.textContent = String(options.text);
  }
  if (options.attrs) {
    for (const [key, value] of Object.entries(options.attrs)) {
      if (value !== undefined && value !== null) {
        node.setAttribute(key, String(value));
      }
    }
  }
  if (options.disabled !== undefined) {
    node.disabled = Boolean(options.disabled);
  }
  if (options.onClick) {
    node.addEventListener("click", options.onClick);
  }
  for (const child of children) {
    if (child === null || child === undefined || child === false) continue;
    node.append(child instanceof Node ? child : document.createTextNode(String(child)));
  }
  return node;
}

function clearElement(node) {
  node.replaceChildren();
}

function showPanel(name) {
  dom.panelLoading.classList.toggle("hidden", name !== "loading");
  dom.panelUnsupported.classList.toggle("hidden", name !== "unsupported");
  dom.panelPermission.classList.toggle("hidden", name !== "permission");
  dom.panelMain.classList.toggle("hidden", name !== "main");
}

function showToast(message) {
  if (state.toastTimer) {
    clearTimeout(state.toastTimer);
  }
  dom.toast.textContent = message;
  dom.toast.classList.remove("hidden");
  state.toastTimer = setTimeout(() => {
    dom.toast.classList.add("hidden");
    state.toastTimer = null;
  }, 2400);
}

function setInlineStatus(node, message, tone = "") {
  node.textContent = message;
  node.className = "inline-status";
  if (tone) node.classList.add(tone);
  node.classList.remove("hidden");
}

function hideInlineStatus(node) {
  node.classList.add("hidden");
  node.textContent = "";
}

function openConfirmModal({ title, message, confirmText = "Xác nhận xóa", onConfirm }) {
  dom.confirmTitle.textContent = title;
  dom.confirmMessage.textContent = message;
  dom.confirmOk.textContent = confirmText;
  state.confirmAction = onConfirm;
  dom.confirmModal.classList.remove("hidden");
  dom.confirmCancel.focus();
}

function closeConfirmModal() {
  dom.confirmModal.classList.add("hidden");
  state.confirmAction = null;
}

async function copyText(text, label) {
  try {
    await navigator.clipboard.writeText(text);
    showToast(`Đã sao chép ${label}`);
  } catch {
    const area = document.createElement("textarea");
    area.value = text;
    area.setAttribute("readonly", "");
    area.style.position = "fixed";
    area.style.opacity = "0";
    document.body.append(area);
    area.select();
    const ok = document.execCommand("copy");
    area.remove();
    showToast(ok ? `Đã sao chép ${label}` : `Không thể sao chép ${label}`);
  }
}

async function ensureOriginsPermission(origins) {
  const unique = Array.from(new Set(origins.filter(Boolean)));
  if (unique.length === 0) return true;

  const missing = [];
  for (const origin of unique) {
    const has = await chrome.permissions.contains({ origins: [origin] });
    if (!has) missing.push(origin);
  }
  if (missing.length === 0) return true;

  return chrome.permissions.request({ origins: missing });
}

async function resolveCookieStoreId(tab) {
  try {
    const stores = await chrome.cookies.getAllCookieStores();
    const matched = stores.find((store) => Array.isArray(store.tabIds) && store.tabIds.includes(tab.id));
    if (matched) return matched.id;
  } catch {
    // Fallback below
  }
  return tab.incognito ? "1" : "0";
}

async function safeGetAllCookies(query) {
  try {
    return await chrome.cookies.getAll({ ...query, partitionKey: {} });
  } catch {
    return chrome.cookies.getAll(query);
  }
}

async function fetchSiteCookies(tabInfo, storeId, scope = "domain") {
  if (!tabInfo?.supported) return [];
  const merged = new Map();
  const addList = (list) => {
    for (const cookie of list || []) {
      merged.set(getCookieKey(cookie), cookie);
    }
  };

  if (scope === "domain" && tabInfo.registrableDomain) {
    const [byDomain, byUrl] = await Promise.all([
      safeGetAllCookies({ domain: tabInfo.registrableDomain, storeId }),
      safeGetAllCookies({ url: tabInfo.url.href, storeId })
    ]);
    addList(byDomain);
    addList(byUrl);
  } else {
    addList(await safeGetAllCookies({ url: tabInfo.url.href, storeId }));
  }

  return Array.from(merged.values());
}

async function removeSingleCookie(cookie, storeId) {
  const details = {
    url: buildCookieUrl(cookie),
    name: cookie.name,
    storeId: cookie.storeId ?? storeId
  };
  const pk = normalizePartitionKey(cookie.partitionKey);
  if (pk) {
    try {
      return await chrome.cookies.remove({ ...details, partitionKey: pk });
    } catch {
      return chrome.cookies.remove(details);
    }
  }
  return chrome.cookies.remove(details);
}

function enrichCookie(cookie) {
  const key = getCookieKey(cookie);
  const categoryInfo = categorizeCookie(cookie, { pageDomain: state.tabInfo?.hostname || "" });
  const security = evaluateCookieSecurity(cookie, {
    pageProtocol: state.tabInfo?.protocol || "https:",
    category: categoryInfo.category
  });
  const decoded = decodeCookieValue(cookie.value);
  return {
    key,
    cookie,
    categoryInfo,
    security,
    decoded,
    sizeBytes: getCookieSizeBytes(cookie)
  };
}

function sortEntries(entries) {
  const mode = state.sortMode;
  return [...entries].sort((a, b) => {
    if (mode === "name") {
      return a.cookie.name.localeCompare(b.cookie.name) || a.cookie.domain.localeCompare(b.cookie.domain);
    }
    if (mode === "security") {
      if (a.security.score !== b.security.score) return a.security.score - b.security.score;
      return a.cookie.name.localeCompare(b.cookie.name);
    }
    if (mode === "size") {
      if (a.sizeBytes !== b.sizeBytes) return b.sizeBytes - a.sizeBytes;
      return a.cookie.name.localeCompare(b.cookie.name);
    }
    const catDiff = CATEGORY_ORDER.indexOf(a.categoryInfo.category) - CATEGORY_ORDER.indexOf(b.categoryInfo.category);
    if (catDiff !== 0) return catDiff;
    return a.cookie.name.localeCompare(b.cookie.name);
  });
}

function updateScopeOptionLabel() {
  const opt = dom.readScope.querySelector('option[value="domain"]');
  if (!opt || !state.tabInfo?.supported) return;
  const reg = state.tabInfo.registrableDomain;
  opt.textContent = isIpOrLocalhost(reg) ? `Tên miền (${reg})` : `Toàn tên miền (*.${reg})`;
}

async function loadCookiesAndRender() {
  if (!state.tabInfo?.supported) return;

  updateScopeOptionLabel();
  const cookies = await fetchSiteCookies(state.tabInfo, state.storeId, state.readScope);

  state.rawCookies = cookies;
  state.entries = sortEntries(cookies.map(enrichCookie));
  state.grouped = groupCookiesByCategory(state.entries);
  state.snapshot = await loadSnapshot(state.tabInfo.origin, { storeId: state.storeId });

  renderOverview();
  renderDiffTab();
  renderToolsTab();
}

function getFilteredEntries() {
  const query = state.searchQuery.trim().toLowerCase();
  return state.entries.filter((entry) => {
    if (state.filterCategory !== "all" && entry.categoryInfo.category !== state.filterCategory) {
      return false;
    }
    if (!query) return true;
    const nameMatch = entry.cookie.name.toLowerCase().includes(query);
    const valMatch = String(entry.cookie.value || "").toLowerCase().includes(query);
    const decodedMatch = entry.decoded.changed && entry.decoded.decoded.toLowerCase().includes(query);
    return nameMatch || valMatch || decodedMatch;
  });
}

function getScopedCopyCookies() {
  if (state.copyScope === "session") {
    return (state.grouped.groups.session || []).map((entry) => entry.cookie);
  }
  if (state.copyScope === "no_tracking") {
    return state.entries
      .filter((entry) => entry.categoryInfo.category !== "tracking")
      .map((entry) => entry.cookie);
  }
  return state.rawCookies;
}

async function copyCookiesFormatted(cookies, format) {
  if (!cookies || cookies.length === 0) {
    showToast("Không có cookie nào để sao chép");
    return;
  }

  let output = "";
  let toastLabel = "";
  if (format === "session") {
    if (!state.tabInfo?.supported) {
      showToast("Chưa có URL trang hợp lệ để đóng gói phiên");
      return;
    }
    output = formatCookiesAsSessionBundle({
      url: state.tabInfo.url.href,
      origin: state.tabInfo.origin,
      cookies
    });
    toastLabel = `phiên (${cookies.length} cookie + URL)`;
  } else if (format === "header") {
    output = formatCookiesAsHeader(cookies);
    toastLabel = `${cookies.length} cookie (Header string)`;
  } else if (format === "json") {
    output = formatCookiesAsJson(cookies);
    toastLabel = `${cookies.length} cookie (JSON)`;
  } else if (format === "netscape") {
    output = formatCookiesAsNetscape(cookies);
    toastLabel = `${cookies.length} cookie (Netscape)`;
  } else {
    return;
  }

  await copyText(output, toastLabel);
}

function renderOverview() {
  const summary = summarizeSecurity(state.entries);
  dom.tabCountTotal.textContent = String(state.entries.length);
  dom.summaryAvgScore.textContent = state.entries.length > 0 ? String(summary.averageScore) : "--";
  dom.summaryOk.textContent = String(summary.ok);
  dom.summaryWarn.textContent = String(summary.warn);
  dom.summaryCritical.textContent = String(summary.critical);

  // Filter pills
  clearElement(dom.filterPills);
  const pills = [
    { id: "all", label: `Tất cả (${state.entries.length})` },
    ...CATEGORY_ORDER.map((id) => ({
      id,
      label: `${CATEGORIES[id].shortLabel} (${state.grouped.counts[id] || 0})`
    }))
  ];

  for (const pill of pills) {
    dom.filterPills.append(
      el("button", {
        className: `filter-pill${state.filterCategory === pill.id ? " active" : ""}`,
        text: pill.label,
        attrs: { type: "button" },
        onClick: () => {
          state.filterCategory = pill.id;
          renderOverview();
        }
      })
    );
  }

  // Search + category filter
  const query = state.searchQuery.trim().toLowerCase();
  dom.btnClearSearch.classList.toggle("hidden", query.length === 0);

  const filtered = getFilteredEntries();
  const hasFiltered = filtered.length > 0;
  dom.quickCopyCount.textContent = String(filtered.length);
  dom.btnQuickCopySession.disabled = !hasFiltered;
  dom.btnQuickCopyHeader.disabled = !hasFiltered;
  dom.btnQuickCopyJson.disabled = !hasFiltered;
  dom.btnQuickCopyNetscape.disabled = !hasFiltered;

  clearElement(dom.cookieList);

  if (state.entries.length === 0) {
    dom.cookieList.append(
      el("div", { className: "empty-box" }, [
        el("strong", { text: "Không tìm thấy cookie nào cho trang này." }),
        el("br"),
        "Thử chuyển phạm vi sang \"Toàn tên miền\", bấm nút Làm mới (↻), hoặc kiểm tra xem bạn đã đăng nhập trên cửa sổ này chưa."
      ])
    );
    return;
  }

  if (filtered.length === 0) {
    dom.cookieList.append(
      el("div", {
        className: "empty-box",
        text: "Không có cookie nào khớp bộ lọc hoặc từ khóa tìm kiếm."
      })
    );
    return;
  }

  for (const entry of filtered) {
    dom.cookieList.append(buildCookieCard(entry));
  }
}

function buildCookieCard(entry) {
  const { key, cookie, categoryInfo, security, decoded, sizeBytes } = entry;
  const isExpanded = state.expandedKey === key;
  const currentMode = state.viewModes.get(key) ?? (decoded.changed ? "decoded" : "raw");
  const partitionKey = normalizePartitionKey(cookie.partitionKey);

  const card = el("article", {
    className: `cookie-card${isExpanded ? " expanded" : ""}`
  });

  const badgeNodes = [
    el("span", { className: `badge badge-cat-${categoryInfo.category}`, text: categoryInfo.shortLabel }),
    el("span", { className: `badge badge-sec-${security.level}`, text: security.label })
  ];
  if (security.attributes.httpOnly) {
    badgeNodes.push(el("span", { className: "badge badge-flag", text: "HttpOnly" }));
  }
  if (partitionKey) {
    badgeNodes.push(el("span", { className: "badge badge-flag", text: "CHIPS" }));
  }

  const expandBtn = el(
    "button",
    {
      className: "cookie-header",
      attrs: { type: "button", "aria-expanded": String(isExpanded) },
      onClick: () => {
        state.expandedKey = isExpanded ? null : key;
        renderOverview();
      }
    },
    [
      el("div", { className: "cookie-top-row" }, [
        el("span", { className: "cookie-name", text: cookie.name, attrs: { title: cookie.name } }),
        el("span", { className: "cookie-chevron", text: isExpanded ? "▲" : "▼" })
      ]),
      el("div", { className: "cookie-meta-row" }, [
        el("div", { className: "badge-group" }, badgeNodes),
        el("span", { className: "cookie-domain-mini", text: cookie.domain, attrs: { title: cookie.domain } })
      ])
    ]
  );

  const quickCopyBtn = el("button", {
    className: "cookie-copy-mini",
    text: "Chép",
    attrs: {
      type: "button",
      title: `Sao chép nhanh ${cookie.name}=value`,
      "aria-label": `Sao chép nhanh cookie ${cookie.name}`
    },
    onClick: (event) => {
      event.stopPropagation();
      copyText(formatCookiePair(cookie), `cookie "${cookie.name}"`);
    }
  });

  card.append(el("div", { className: "cookie-header-wrap" }, [expandBtn, quickCopyBtn]));

  if (!isExpanded) return card;

  const displayedValue = currentMode === "decoded" && decoded.changed ? decoded.decoded : decoded.raw;
  const decodeLabel = decoded.changed
    ? `Đã giải mã: ${decoded.steps.join(" → ")}`
    : decoded.truncated
      ? decoded.note
      : "Chuỗi gốc (không phát hiện mã hóa)";

  const attrItems = [
    ["Domain", cookie.hostOnly ? `${cookie.domain} (HostOnly)` : `${cookie.domain} (Subdomain)`],
    ["Path", security.attributes.path],
    ["Hết hạn", security.attributes.expirationLabel, true],
    ["Secure", security.attributes.secure ? "Bật" : "Tắt"],
    ["HttpOnly", security.attributes.httpOnly ? "Bật" : "Tắt"],
    ["SameSite", security.attributes.sameSiteLabel],
    ["Kích thước", formatBytes(sizeBytes)]
  ];
  if (partitionKey) {
    attrItems.push([
      "PartitionKey (CHIPS)",
      `${partitionKey.topLevelSite}${partitionKey.hasCrossSiteAncestor ? " (cross-site)" : ""}`,
      true
    ]);
  }

  const issueNodes = security.issues.length > 0
    ? security.issues.map((issue) =>
        el("li", {
          className: `issue-item issue-${issue.severity}`,
          text: issue.message
        })
      )
    : [el("li", { className: "issue-item issue-ok", text: "Cấu hình hợp lý: không phát hiện thiếu cờ bảo mật." })];

  const bodyChildren = [
    el("div", { className: "value-toolbar" }, [
      el("div", { className: "segmented", attrs: { role: "group", "aria-label": "Chế độ hiển thị giá trị" } }, [
        el("button", {
          className: `seg-btn${currentMode === "raw" ? " active" : ""}`,
          text: "Raw",
          attrs: { type: "button" },
          onClick: () => {
            state.viewModes.set(key, "raw");
            renderOverview();
          }
        }),
        el("button", {
          className: `seg-btn${currentMode === "decoded" ? " active" : ""}`,
          text: "Decoded",
          disabled: !decoded.changed,
          attrs: { type: "button", title: decoded.changed ? "Xem giá trị đã giải mã" : "Không có dữ liệu mã hóa để giải mã" },
          onClick: () => {
            state.viewModes.set(key, "decoded");
            renderOverview();
          }
        })
      ]),
      el("span", { className: "decode-info", text: decodeLabel })
    ]),
    el("pre", { className: "value-box", text: displayedValue || "(giá trị rỗng)" }),
    decoded.note && !decoded.truncated
      ? el("p", { className: "tiny-note", text: decoded.note })
      : null,
    el("div", { className: "attr-grid" }, attrItems.map(([label, val, full]) =>
      el("div", { className: `attr-item${full ? " full" : ""}` }, [
        el("span", { className: "attr-label", text: label }),
        el("span", { className: "attr-val", text: val, attrs: { title: val } })
      ])
    )),
    el("ul", { className: "issues-list" }, issueNodes),
    el("p", { className: "tiny-note", text: `Phân loại: ${categoryInfo.reason}` }),
    el("div", { className: "cookie-actions" }, [
      el("div", { className: "button-row wrap-row" }, [
        el("button", {
          className: "btn btn-secondary btn-sm",
          text: "Sao chép tên",
          attrs: { type: "button" },
          onClick: () => copyText(cookie.name, "tên cookie")
        }),
        el("button", {
          className: "btn btn-secondary btn-sm",
          text: "Sao chép giá trị",
          attrs: { type: "button" },
          onClick: () => copyText(displayedValue, currentMode === "decoded" && decoded.changed ? "giá trị Decoded" : "giá trị Raw")
        }),
        el("button", {
          className: "btn btn-secondary btn-sm",
          text: "Sao chép name=value",
          attrs: { type: "button" },
          onClick: () => copyText(formatCookiePair(cookie), `cặp ${cookie.name}=value`)
        }),
        el("button", {
          className: "btn btn-secondary btn-sm",
          text: "Sửa",
          attrs: { type: "button" },
          onClick: () => openCookieEditor(cookie)
        })
      ]),
      el("button", {
        className: "btn btn-danger-outline btn-sm",
        text: "Xóa cookie này",
        attrs: { type: "button" },
        onClick: () => {
          openConfirmModal({
            title: "Xóa cookie này?",
            message: `Tên: ${cookie.name}\nDomain: ${cookie.domain}\nPath: ${cookie.path}\n\nThao tác này không thể hoàn tác.`,
            confirmText: "Xóa cookie",
            onConfirm: () => removeCookiesBatch([cookie], `cookie "${cookie.name}"`)
          });
        }
      })
    ])
  ];

  card.append(el("div", { className: "cookie-body" }, bodyChildren));
  return card;
}

function renderDiffTab() {
  const hasSnapshot = Boolean(state.snapshot);
  dom.snapshotDot.classList.toggle("hidden", !hasSnapshot);
  dom.btnCompareSnapshot.disabled = !hasSnapshot;
  dom.btnClearSnapshot.disabled = !hasSnapshot;

  if (hasSnapshot) {
    dom.snapshotStatusText.textContent = `Đã chụp lúc ${formatDateTime(state.snapshot.capturedAt)} (${state.snapshot.cookies.length} cookie).`;
  } else {
    dom.snapshotStatusText.textContent = "Chưa có snapshot nào cho trang này. Hãy chụp trạng thái trước khi thao tác trên web.";
  }

  clearElement(dom.diffResults);

  if (!state.lastDiff) {
    if (hasSnapshot) {
      dom.diffResults.append(
        el("div", {
          className: "empty-box",
          text: "Thực hiện thao tác trên trang web (đăng nhập, đổi ngôn ngữ, đặt cookie...), sau đó bấm \"So sánh với hiện tại\"."
        })
      );
    }
    return;
  }

  const { added, removed, modified, unchangedCount } = state.lastDiff;
  dom.diffResults.append(
    el("p", {
      className: "tiny-note",
      text: `Kết quả so sánh: ${added.length} mới tạo • ${removed.length} đã bị xóa • ${modified.length} đã thay đổi • ${unchangedCount} giữ nguyên.`
    })
  );

  if (added.length === 0 && removed.length === 0 && modified.length === 0) {
    dom.diffResults.append(
      el("div", {
        className: "empty-box",
        text: "Không có thay đổi nào giữa snapshot và trạng thái cookie hiện tại."
      })
    );
    return;
  }

  if (added.length > 0) {
    dom.diffResults.append(buildDiffSection("Mới tạo", "added", added.map((c) =>
      el("div", { className: "diff-entry" }, [
        el("span", { className: "diff-entry-name", text: c.name }),
        el("span", { className: "diff-entry-meta", text: `${c.domain}${c.path}` }),
        el("span", { className: "diff-change-line", text: `Giá trị: ${c.value || "(rỗng)"}` })
      ])
    )));
  }

  if (removed.length > 0) {
    dom.diffResults.append(buildDiffSection("Đã bị xóa", "removed", removed.map((c) =>
      el("div", { className: "diff-entry" }, [
        el("span", { className: "diff-entry-name", text: c.name }),
        el("span", { className: "diff-entry-meta", text: `${c.domain}${c.path}` }),
        el("span", { className: "diff-change-line", text: `Giá trị cũ: ${c.value || "(rỗng)"}` })
      ])
    )));
  }

  if (modified.length > 0) {
    dom.diffResults.append(buildDiffSection("Đã thay đổi", "modified", modified.map((item) =>
      el("div", { className: "diff-entry" }, [
        el("span", { className: "diff-entry-name", text: item.after.name }),
        el("span", { className: "diff-entry-meta", text: `${item.after.domain}${item.after.path}` }),
        ...item.changes.map((ch) =>
          el("div", { className: "diff-change-line" }, [
            el("strong", { text: `${ch.label}: ` }),
            `${ch.before} → ${ch.after}`
          ])
        )
      ])
    )));
  }
}

function buildDiffSection(title, variant, entries) {
  return el("section", { className: `diff-group diff-group-${variant}` }, [
    el("div", { className: "diff-group-header" }, [
      el("span", { text: title }),
      el("span", { text: String(entries.length) })
    ]),
    ...entries
  ]);
}

function renderToolsTab() {
  const { counts } = state.grouped;
  const scopedCookies = getScopedCopyCookies();
  const hasScoped = scopedCookies.length > 0;
  dom.copyScope.value = state.copyScope;
  dom.copyScopeCount.textContent = `${scopedCookies.length} cookie`;
  dom.btnCopySession.disabled = !hasScoped;
  dom.btnCopyHeader.disabled = !hasScoped;
  dom.btnCopyJson.disabled = !hasScoped;
  dom.btnCopyNetscape.disabled = !hasScoped;

  dom.countCleanTracking.textContent = String(counts.tracking || 0);
  dom.countCleanPreferences.textContent = String(counts.preferences || 0);
  dom.countCleanOther.textContent = String(counts.other || 0);
  dom.countCleanSession.textContent = String(counts.session || 0);

  dom.btnCleanTracking.disabled = (counts.tracking || 0) === 0;
  dom.btnCleanPreferences.disabled = (counts.preferences || 0) === 0;
  dom.btnCleanOther.disabled = (counts.other || 0) === 0;
  dom.btnCleanSession.disabled = (counts.session || 0) === 0;
  dom.btnExportJson.disabled = state.rawCookies.length === 0;
}

function setPasteBadge(text, variant = "neutral") {
  dom.pasteDetectedBadge.textContent = text;
  dom.pasteDetectedBadge.className = `badge badge-${variant}`;
}

const PENDING_OPEN_KEY = "cookielens_pending_open";

function formatApplySummary(result, totalCount) {
  const parts = [];
  if (result.clearedCount > 0) parts.push(`Đã dọn ${result.clearedCount} cookie cũ`);
  parts.push(`Đã nạp ${result.restored ?? 0}/${totalCount} cookie`);
  if (result.skippedExpired > 0) parts.push(`bỏ qua ${result.skippedExpired} hết hạn`);
  if (result.failed > 0) parts.push(`${result.failed} lỗi`);
  const base = parts.join(" • ");
  if (Array.isArray(result.errorNotes) && result.errorNotes.length > 0) {
    return `${base} (${result.errorNotes.join("; ")})`;
  }
  return base;
}

async function checkPastePermissions(targetUrl, cookies) {
  const seq = ++state.pasteCheckSeq;
  const targetInfo = inspectTabUrl(targetUrl);
  if (!targetInfo.supported || !Array.isArray(cookies) || cookies.length === 0) {
    state.pasteMissingOrigins = [];
    state.pastePermChecking = false;
    dom.pastePermHint.classList.add("hidden");
    dom.pastePermHint.textContent = "";
    dom.btnApplyAndOpen.textContent = "Áp dụng cookie & Mở trang";
    dom.btnApplyAndOpen.disabled = true;
    return;
  }

  state.pastePermChecking = true;
  dom.btnApplyAndOpen.disabled = true;
  dom.btnApplyAndOpen.textContent = "Đang kiểm tra quyền...";

  const originSet = new Set(buildSiteOriginPatterns(targetInfo.url));
  for (const cookie of cookies) {
    if (cookie.domain) {
      for (const pat of getCookieSiteOriginPatterns(cookie)) {
        originSet.add(pat);
      }
    }
  }

  const missing = [];
  for (const origin of originSet) {
    try {
      const has = await chrome.permissions.contains({ origins: [origin] });
      if (!has) missing.push(origin);
    } catch {
      missing.push(origin);
    }
  }

  if (seq !== state.pasteCheckSeq) return;
  state.pasteMissingOrigins = missing;
  state.pastePermChecking = false;
  dom.btnApplyAndOpen.textContent = "Áp dụng cookie & Mở trang";
  dom.btnApplyAndOpen.disabled = false;

  if (missing.length > 0) {
    dom.pastePermHint.textContent = `Khi bấm mở, trình duyệt sẽ hỏi quyền ghi cookie cho: ${missing.join(", ")}`;
    dom.pastePermHint.classList.remove("hidden");
  } else {
    dom.pastePermHint.classList.add("hidden");
    dom.pastePermHint.textContent = "";
  }
}

function refreshPastePreview() {
  hideInlineStatus(dom.pasteResult);
  const rawText = dom.pasteCookieInput.value.trim();

  if (!rawText) {
    state.pasteParsed = null;
    state.pasteMissingOrigins = [];
    state.pastePermChecking = false;
    state.pasteCheckSeq++;
    setPasteBadge("Chưa có dữ liệu", "neutral");
    dom.pastePermHint.classList.add("hidden");
    dom.pastePermHint.textContent = "";
    dom.btnApplyAndOpen.textContent = "Áp dụng cookie & Mở trang";
    dom.btnApplyAndOpen.disabled = true;
    return;
  }

  const manualUrl = normalizeTargetUrlInput(dom.pasteTargetUrl.value.trim());
  const fallbackForParse = manualUrl || (state.tabInfo?.supported ? state.tabInfo.url.href : "");

  let parsed;
  try {
    parsed = parsePastedCookies(rawText, fallbackForParse);
  } catch (err) {
    state.pasteParsed = null;
    state.pasteMissingOrigins = [];
    state.pastePermChecking = false;
    state.pasteCheckSeq++;
    setPasteBadge("Lỗi định dạng", "sec-critical");
    dom.pastePermHint.classList.add("hidden");
    dom.btnApplyAndOpen.textContent = "Áp dụng cookie & Mở trang";
    dom.btnApplyAndOpen.disabled = true;
    setInlineStatus(dom.pasteResult, err.message || "Không thể đọc dữ liệu cookie dán vào.", "error");
    return;
  }

  // Auto-fill target URL when user hasn't manually edited it
  if (!state.pasteTargetUrlTouched && parsed.targetUrl) {
    dom.pasteTargetUrl.value = parsed.targetUrl;
  }

  const rawFinalUrl = dom.pasteTargetUrl.value.trim() || parsed.targetUrl;
  const finalUrl = normalizeTargetUrlInput(rawFinalUrl);
  const targetInfo = inspectTabUrl(finalUrl);

  // If format is HTTP Header and we have a valid final URL, re-parse so every cookie gets domain/secure
  if (parsed.format === "header" && targetInfo.supported) {
    parsed = parsePastedCookies(rawText, targetInfo.url.href);
  }

  state.pasteParsed = parsed;
  setPasteBadge(`${parsed.formatLabel} • ${parsed.cookies.length}`, "sec-ok");

  if (!finalUrl) {
    state.pasteCheckSeq++;
    state.pastePermChecking = false;
    dom.btnApplyAndOpen.textContent = "Áp dụng cookie & Mở trang";
    dom.btnApplyAndOpen.disabled = true;
    dom.pastePermHint.classList.add("hidden");
    setInlineStatus(dom.pasteResult, "Hãy nhập URL trang web đích (ví dụ: facebook.com) ở ô bên trên.", "error");
    return;
  }

  if (!targetInfo.supported) {
    state.pasteCheckSeq++;
    state.pastePermChecking = false;
    dom.btnApplyAndOpen.textContent = "Áp dụng cookie & Mở trang";
    dom.btnApplyAndOpen.disabled = true;
    dom.pastePermHint.classList.add("hidden");
    setInlineStatus(dom.pasteResult, targetInfo.reason || "URL trang web đích không hợp lệ.", "error");
    return;
  }

  checkPastePermissions(targetInfo.url.href, parsed.cookies);
}

async function readTextFromClipboard() {
  try {
    return await navigator.clipboard.readText();
  } catch {
    const prev = dom.pasteCookieInput.value;
    dom.pasteCookieInput.value = "";
    dom.pasteCookieInput.focus();
    const ok = document.execCommand("paste");
    const pasted = dom.pasteCookieInput.value;
    if (!ok || !pasted) {
      dom.pasteCookieInput.value = prev;
      return null;
    }
    return pasted;
  }
}

async function applyClipboardRead() {
  const text = await readTextFromClipboard();
  if (text === null) {
    showToast("Trình duyệt chặn đọc clipboard tự động — hãy bấm Ctrl+V vào ô nhập.");
    dom.pasteCookieInput.focus();
    return;
  }
  if (!text.trim()) {
    showToast("Clipboard đang trống");
    return;
  }
  dom.pasteCookieInput.value = text;
  state.pasteTargetUrlTouched = false;
  refreshPastePreview();
  showToast("Đã dán dữ liệu từ clipboard");
}

function handlePasteClipboard() {
  if (state.hasClipboardRead) {
    applyClipboardRead();
    return;
  }

  // Request optional clipboardRead synchronously inside the click handler to keep user gesture
  if (chrome.permissions && typeof chrome.permissions.request === "function") {
    chrome.permissions.request({ permissions: ["clipboardRead"] }, async (granted) => {
      if (chrome.runtime.lastError || !granted) {
        showToast("Hãy nhấn Ctrl+V vào ô nhập để dán cookie.");
        dom.pasteCookieInput.focus();
        return;
      }
      state.hasClipboardRead = true;
      await applyClipboardRead();
    });
    return;
  }

  applyClipboardRead();
}

function clearPasteForm() {
  dom.pasteCookieInput.value = "";
  dom.pasteTargetUrl.value = "";
  state.pasteTargetUrlTouched = false;
  state.pasteParsed = null;
  state.pasteMissingOrigins = [];
  state.pastePermChecking = false;
  state.pasteCheckSeq++;
  setPasteBadge("Chưa có dữ liệu", "neutral");
  dom.pastePermHint.classList.add("hidden");
  dom.pastePermHint.textContent = "";
  hideInlineStatus(dom.pasteResult);
  dom.btnApplyAndOpen.textContent = "Áp dụng cookie & Mở trang";
  dom.btnApplyAndOpen.disabled = true;
}

function handleApplyPastedCookiesAndOpen() {
  if (state.pastePermChecking) return;

  const parsed = state.pasteParsed;
  const rawUrl = dom.pasteTargetUrl.value.trim();
  const normalizedUrl = normalizeTargetUrlInput(rawUrl);
  const targetInfo = inspectTabUrl(normalizedUrl);

  if (!parsed || !Array.isArray(parsed.cookies) || parsed.cookies.length === 0) {
    setInlineStatus(dom.pasteResult, "Chưa có dữ liệu cookie hợp lệ để áp dụng.", "error");
    return;
  }
  if (!targetInfo.supported) {
    setInlineStatus(dom.pasteResult, targetInfo.reason || "URL trang web đích không hợp lệ.", "error");
    return;
  }

  if (normalizedUrl !== rawUrl) {
    dom.pasteTargetUrl.value = targetInfo.url.href;
  }

  const finalUrl = targetInfo.url.href;
  const cookiesToApply =
    parsed.format === "header"
      ? parsePastedCookies(dom.pasteCookieInput.value.trim(), finalUrl).cookies
      : parsed.cookies;

  const requiredOriginSet = new Set(buildSiteOriginPatterns(targetInfo.url));
  for (const cookie of cookiesToApply) {
    if (cookie.domain) {
      for (const pat of getCookieSiteOriginPatterns(cookie)) {
        requiredOriginSet.add(pat);
      }
    }
  }

  const job = {
    targetUrl: finalUrl,
    cookies: cookiesToApply,
    storeId: state.storeId,
    clearExisting: dom.pasteClearExisting.checked,
    openNewTab: dom.pasteOpenNewTab.checked,
    tabId: state.tab?.id ?? null,
    requiredOrigins: Array.from(requiredOriginSet),
    createdAt: Date.now()
  };

  const missingOrigins = [...state.pasteMissingOrigins];

  const handleWorkerResult = (res) => {
    dom.btnApplyAndOpen.disabled = false;
    dom.btnApplyAndOpen.textContent = "Áp dụng cookie & Mở trang";
    if (!res || res.skipped || res.missing) return;
    if (!res.ok) {
      const msg = res.error || formatApplySummary(res, cookiesToApply.length);
      setInlineStatus(dom.pasteResult, msg, "error");
      return;
    }
    const summary = formatApplySummary(res, cookiesToApply.length);
    setInlineStatus(dom.pasteResult, `${summary} — đã mở trang.`, res.failed > 0 ? "error" : "success");
    showToast(`Đã nạp ${res.restored ?? 0} cookie & mở trang`);
  };

  // CRITICAL MV3 rule: persist ephemeral job & call chrome.permissions.request synchronously
  // inside the click handler (NO prior await!) so background.js finishes the job even if
  // Chrome's permission prompt destroys the popup.
  if (missingOrigins.length > 0) {
    dom.btnApplyAndOpen.disabled = true;
    setInlineStatus(
      dom.pasteResult,
      "Đang chờ bạn cấp quyền ghi cookie — sau khi bấm Cho phép, trang web sẽ tự mở.",
      ""
    );
    chrome.storage.session.set({ [PENDING_OPEN_KEY]: job });
    chrome.permissions.request({ origins: missingOrigins }, (granted) => {
      if (chrome.runtime.lastError) {
        chrome.storage.session.remove(PENDING_OPEN_KEY);
        dom.btnApplyAndOpen.disabled = false;
        setInlineStatus(dom.pasteResult, `Không thể xin quyền: ${chrome.runtime.lastError.message}`, "error");
        return;
      }
      if (!granted) {
        chrome.storage.session.remove(PENDING_OPEN_KEY);
        dom.btnApplyAndOpen.disabled = false;
        setInlineStatus(dom.pasteResult, "Bạn đã từ chối quyền ghi cookie cho trang web đích.", "error");
        return;
      }
      state.pasteMissingOrigins = [];
      dom.pastePermHint.classList.add("hidden");
      // Fallback trigger if popup remained open after permission grant
      setTimeout(() => {
        chrome.runtime.sendMessage({ type: "COOKIELENS_CONSUME_PENDING" }, handleWorkerResult);
      }, 150);
    });
    return;
  }

  dom.btnApplyAndOpen.disabled = true;
  dom.btnApplyAndOpen.textContent = "Đang nạp cookie...";
  chrome.runtime.sendMessage({ type: "COOKIELENS_APPLY_AND_OPEN", job }, (res) => {
    if (chrome.runtime.lastError) {
      dom.btnApplyAndOpen.disabled = false;
      dom.btnApplyAndOpen.textContent = "Áp dụng cookie & Mở trang";
      setInlineStatus(
        dom.pasteResult,
        `Không thể liên hệ service worker: ${chrome.runtime.lastError.message}`,
        "error"
      );
      return;
    }
    handleWorkerResult(res);
  });
}

function toDateTimeLocalValue(epochSeconds) {
  const date = new Date(epochSeconds * 1000);
  if (Number.isNaN(date.getTime())) return "";
  const pad = (n) => String(n).padStart(2, "0");
  return `${date.getFullYear()}-${pad(date.getMonth() + 1)}-${pad(date.getDate())}T${pad(date.getHours())}:${pad(date.getMinutes())}`;
}

function syncEditorExpiryVisibility() {
  const isSession = dom.editorSession.checked;
  dom.editorExpiryWrap.classList.toggle("hidden", isSession);
  dom.editorExpiry.disabled = isSession;
}

function openCookieEditor(existingCookie = null) {
  state.editingCookie = existingCookie;
  hideInlineStatus(dom.editorError);

  if (existingCookie) {
    dom.editorTitle.textContent = `Sửa cookie: ${existingCookie.name}`;
    dom.editorName.value = existingCookie.name || "";
    dom.editorValue.value = existingCookie.value || "";
    dom.editorDomain.value = existingCookie.domain || "";
    dom.editorPath.value = existingCookie.path || "/";
    dom.editorSameSite.value = existingCookie.sameSite || "unspecified";
    dom.editorSecure.checked = Boolean(existingCookie.secure);
    dom.editorHttpOnly.checked = Boolean(existingCookie.httpOnly);
    dom.editorHostOnly.checked = Boolean(existingCookie.hostOnly);
    const hasExp =
      !existingCookie.session &&
      typeof existingCookie.expirationDate === "number" &&
      Number.isFinite(existingCookie.expirationDate);
    dom.editorSession.checked = !hasExp;
    dom.editorExpiry.value = hasExp
      ? toDateTimeLocalValue(existingCookie.expirationDate)
      : toDateTimeLocalValue(Math.floor(Date.now() / 1000) + 7 * 86400);
  } else {
    dom.editorTitle.textContent = "Thêm cookie mới";
    dom.editorName.value = "";
    dom.editorValue.value = "";
    dom.editorDomain.value = state.tabInfo?.hostname || "";
    dom.editorPath.value = "/";
    dom.editorSameSite.value = "lax";
    dom.editorSecure.checked = state.tabInfo?.protocol === "https:";
    dom.editorHttpOnly.checked = false;
    dom.editorHostOnly.checked = true;
    dom.editorSession.checked = true;
    dom.editorExpiry.value = toDateTimeLocalValue(Math.floor(Date.now() / 1000) + 7 * 86400);
  }

  syncEditorExpiryVisibility();
  dom.editorModal.classList.remove("hidden");
  dom.editorName.focus();
}

function closeCookieEditor() {
  dom.editorModal.classList.add("hidden");
  state.editingCookie = null;
  hideInlineStatus(dom.editorError);
}

async function handleSaveCookieEditor(event) {
  event.preventDefault();
  hideInlineStatus(dom.editorError);

  const name = dom.editorName.value.trim();
  const value = dom.editorValue.value;
  const domain = dom.editorDomain.value.trim();
  const rawPath = dom.editorPath.value.trim() || "/";
  const path = rawPath.startsWith("/") ? rawPath : `/${rawPath}`;
  const sameSite = dom.editorSameSite.value;
  const secure = dom.editorSecure.checked;
  const httpOnly = dom.editorHttpOnly.checked;
  const hostOnly = dom.editorHostOnly.checked;
  const session = dom.editorSession.checked;

  if (!name) {
    setInlineStatus(dom.editorError, "Vui lòng nhập tên cookie.", "error");
    return;
  }
  if (!domain) {
    setInlineStatus(dom.editorError, "Vui lòng nhập domain cho cookie.", "error");
    return;
  }
  if (sameSite === "no_restriction" && !secure) {
    setInlineStatus(dom.editorError, "SameSite=None bắt buộc phải bật cờ Secure.", "error");
    return;
  }
  if (name.startsWith("__Host-") && (!secure || !hostOnly || path !== "/")) {
    setInlineStatus(dom.editorError, "Tiền tố __Host- bắt buộc bật Secure, HostOnly và Path=\"/\".", "error");
    return;
  }
  if (name.startsWith("__Secure-") && !secure) {
    setInlineStatus(dom.editorError, "Tiền tố __Secure- bắt buộc phải bật cờ Secure.", "error");
    return;
  }

  const nextCookie = {
    name,
    value,
    domain,
    path,
    sameSite,
    secure,
    httpOnly,
    hostOnly,
    session
  };

  if (!session) {
    const parsedMs = Date.parse(dom.editorExpiry.value);
    if (Number.isNaN(parsedMs) || parsedMs <= Date.now()) {
      setInlineStatus(dom.editorError, "Vui lòng chọn thời điểm hết hạn ở tương lai.", "error");
      return;
    }
    nextCookie.expirationDate = Math.floor(parsedMs / 1000);
  }

  const oldCookie = state.editingCookie;
  if (oldCookie?.partitionKey) {
    nextCookie.partitionKey = normalizePartitionKey(oldCookie.partitionKey);
  }

  const originsNeeded = getCookieSiteOriginPatterns(nextCookie);
  if (oldCookie) originsNeeded.push(...getCookieSiteOriginPatterns(oldCookie));
  const granted = await ensureOriginsPermission(originsNeeded);
  if (!granted) {
    setInlineStatus(dom.editorError, "Chưa được cấp quyền ghi cookie cho domain này.", "error");
    return;
  }

  const prepared = buildSetCookieDetails(nextCookie, state.storeId);
  if (prepared.expired) {
    setInlineStatus(dom.editorError, "Thời điểm hết hạn đã qua.", "error");
    return;
  }

  try {
    if (
      oldCookie &&
      (oldCookie.name !== nextCookie.name ||
        oldCookie.domain !== nextCookie.domain ||
        oldCookie.path !== nextCookie.path ||
        Boolean(oldCookie.hostOnly) !== Boolean(nextCookie.hostOnly))
    ) {
      await removeSingleCookie(oldCookie, state.storeId);
    }

    const saved = await chrome.cookies.set(prepared.details);
    if (!saved) {
      setInlineStatus(dom.editorError, "Trình duyệt từ chối lưu cookie này (kiểm tra lại domain/cờ).", "error");
      return;
    }
  } catch (err) {
    setInlineStatus(dom.editorError, `Không thể lưu cookie: ${err?.message || "lỗi"}`, "error");
    return;
  }

  closeCookieEditor();
  showToast(oldCookie ? `Đã cập nhật "${name}"` : `Đã thêm cookie "${name}"`);
  await loadCookiesAndRender();
}

function switchTab(tabId) {
  state.activeTab = tabId;
  for (const btn of dom.tabButtons) {
    const active = btn.dataset.tab === tabId;
    btn.classList.toggle("active", active);
    btn.setAttribute("aria-selected", String(active));
  }
  for (const [id, panel] of Object.entries(dom.tabPanels)) {
    panel.classList.toggle("hidden", id !== tabId);
    panel.classList.toggle("active", id === tabId);
  }
}

async function removeCookiesBatch(cookies, description) {
  if (!cookies || cookies.length === 0) return;

  const originsNeeded = [];
  for (const cookie of cookies) {
    originsNeeded.push(...getCookieSiteOriginPatterns(cookie));
  }
  const granted = await ensureOriginsPermission(originsNeeded);
  if (!granted) {
    showToast("Chưa được cấp quyền để xóa một số cookie");
    return;
  }

  let removed = 0;
  let failed = 0;

  for (const cookie of cookies) {
    try {
      const result = await removeSingleCookie(cookie, state.storeId);
      if (result) {
        removed++;
      } else {
        failed++;
      }
    } catch {
      failed++;
    }
  }

  if (failed > 0) {
    showToast(`Đã xóa ${removed} (${failed} thất bại) — ${description}`);
  } else {
    showToast(`Đã xóa ${removed} — ${description}`);
  }

  await loadCookiesAndRender();
}

function promptDeleteCategory(categoryId) {
  const entries = state.grouped.groups[categoryId] || [];
  if (entries.length === 0) return;
  const cookies = entries.map((e) => e.cookie);
  const meta = CATEGORIES[categoryId];

  const extra = categoryId === "tracking"
    ? "\n\nCác cookie thuộc nhóm Phiên đăng nhập sẽ được giữ nguyên."
    : categoryId === "session"
      ? "\n\nCảnh báo: Bạn có thể bị đăng xuất khỏi trang web này."
      : "";

  openConfirmModal({
    title: `Xóa toàn bộ cookie ${meta.label}?`,
    message: `Sẽ xóa ${cookies.length} cookie trong nhóm "${meta.label}" trên trang hiện tại.${extra}`,
    confirmText: `Xóa ${cookies.length} cookie`,
    onConfirm: () => removeCookiesBatch(cookies, `nhóm ${meta.shortLabel}`)
  });
}

async function handleExportJson() {
  if (state.rawCookies.length === 0) {
    showToast("Không có cookie nào để xuất");
    return;
  }

  const password = dom.exportPassword.value;
  const payload = createBackupPayload({
    origin: state.tabInfo.origin,
    cookies: state.rawCookies
  });

  let outputObj = payload;
  let suffix = "plain";
  if (password.length > 0) {
    dom.btnExportJson.disabled = true;
    try {
      outputObj = await encryptBackup(payload, password);
      suffix = "encrypted";
    } catch (err) {
      showToast(err.message || "Không thể mã hóa tệp");
      dom.btnExportJson.disabled = false;
      return;
    } finally {
      dom.btnExportJson.disabled = state.rawCookies.length === 0;
    }
  }

  const json = JSON.stringify(outputObj, null, 2);
  const blob = new Blob([json], { type: "application/json" });
  const objectUrl = URL.createObjectURL(blob);
  const dateStamp = new Date().toISOString().slice(0, 10);
  const safeHost = state.tabInfo.hostname.replace(/[^a-zA-Z0-9.-]/g, "_");
  const anchor = document.createElement("a");
  anchor.href = objectUrl;
  anchor.download = `cookielens-${safeHost}-${dateStamp}-${suffix}.json`;
  document.body.append(anchor);
  anchor.click();
  anchor.remove();
  setTimeout(() => URL.revokeObjectURL(objectUrl), 1000);

  dom.exportPassword.value = "";
  showToast(
    suffix === "encrypted"
      ? `Đã xuất ${state.rawCookies.length} cookie (mã hóa AES-GCM)`
      : `Đã xuất ${state.rawCookies.length} cookie ra JSON`
  );
}

async function handleImportFileSelection(event) {
  hideInlineStatus(dom.importResult);
  state.pendingImport = null;
  dom.btnImportJson.disabled = true;
  dom.importPasswordWrap.classList.add("hidden");
  dom.importPassword.value = "";

  const file = event.target.files?.[0];
  if (!file) {
    dom.importFileInfo.classList.add("hidden");
    return;
  }

  try {
    const text = await file.text();
    const parsed = parseBackupFile(text);
    state.pendingImport = { ...parsed, fileName: file.name };

    if (parsed.encrypted) {
      dom.importFileInfo.textContent = `Tệp mã hóa: ${file.name} — nhập mật khẩu để giải mã và khôi phục.`;
      dom.importPasswordWrap.classList.remove("hidden");
    } else {
      dom.importFileInfo.textContent = `Tệp JSON thường: ${file.name} (${parsed.doc.cookies.length} cookie).`;
    }
    dom.importFileInfo.classList.remove("hidden");
    dom.btnImportJson.disabled = false;
  } catch (err) {
    dom.importFileInfo.classList.add("hidden");
    setInlineStatus(dom.importResult, err.message || "Không thể đọc tệp JSON.", "error");
  }
}

async function handleImportRestore() {
  if (!state.pendingImport) return;
  hideInlineStatus(dom.importResult);

  let doc = state.pendingImport.doc;
  if (state.pendingImport.encrypted) {
    const pw = dom.importPassword.value;
    if (!pw) {
      setInlineStatus(dom.importResult, "Vui lòng nhập mật khẩu để giải mã tệp.", "error");
      return;
    }
    try {
      doc = await decryptBackup(doc, pw);
    } catch (err) {
      setInlineStatus(dom.importResult, err.message || "Giải mã thất bại.", "error");
      return;
    }
  }

  const cookiesToRestore = doc.cookies || [];
  if (cookiesToRestore.length === 0) {
    setInlineStatus(dom.importResult, "Tệp sao lưu không chứa cookie nào.", "error");
    return;
  }

  // Request permission for any target cookie registrable domains missing from current grant
  const targetOrigins = [];
  for (const cookie of cookiesToRestore) {
    targetOrigins.push(...getCookieSiteOriginPatterns(cookie));
  }
  const granted = await ensureOriginsPermission(targetOrigins);
  if (!granted) {
    setInlineStatus(dom.importResult, "Chưa được cấp quyền ghi cookie cho các tên miền trong tệp.", "error");
    return;
  }

  let restored = 0;
  let skippedExpired = 0;
  let failed = 0;

  for (const cookie of cookiesToRestore) {
    const prepared = buildSetCookieDetails(cookie, state.storeId);
    if (prepared.expired) {
      skippedExpired++;
      continue;
    }
    try {
      const res = await chrome.cookies.set(prepared.details);
      if (res) {
        restored++;
      } else {
        failed++;
      }
    } catch {
      failed++;
    }
  }

  const parts = [`Đã khôi phục ${restored}/${cookiesToRestore.length} cookie`];
  if (skippedExpired > 0) parts.push(`bỏ qua ${skippedExpired} hết hạn`);
  if (failed > 0) parts.push(`${failed} lỗi`);
  setInlineStatus(dom.importResult, parts.join(" • "), failed > 0 ? "error" : "success");

  dom.importPassword.value = "";
  await loadCookiesAndRender();
}

function togglePasswordVisibility(inputEl, buttonEl) {
  const isHidden = inputEl.type === "password";
  inputEl.type = isHidden ? "text" : "password";
  buttonEl.textContent = isHidden ? "Ẩn" : "Hiện";
}

function bindEvents() {
  dom.btnRefresh.addEventListener("click", async () => {
    if (!state.tabInfo?.supported) {
      await init();
      return;
    }
    const hasPerm = await chrome.permissions.contains({ origins: state.tabInfo.siteOriginPatterns });
    if (!hasPerm) {
      dom.permissionOriginBox.textContent = state.tabInfo.siteOriginPatterns.join("  •  ");
      showPanel("permission");
      return;
    }
    await loadCookiesAndRender();
    showToast("Đã làm mới dữ liệu cookie");
  });

  // IMPORTANT: Call chrome.permissions.request synchronously inside the click handler (no prior await)
  dom.btnRequestPermission.addEventListener("click", () => {
    if (!state.tabInfo?.siteOriginPatterns?.length) return;
    hideInlineStatus(dom.permissionStatus);
    chrome.permissions.request({ origins: state.tabInfo.siteOriginPatterns }, async (granted) => {
      if (chrome.runtime.lastError) {
        setInlineStatus(dom.permissionStatus, `Không thể xin quyền: ${chrome.runtime.lastError.message}`, "error");
        return;
      }
      if (!granted) {
        setInlineStatus(dom.permissionStatus, "Bạn đã từ chối quyền. Nhấn lại nút khi muốn cho phép.", "error");
        return;
      }
      showPanel("main");
      await loadCookiesAndRender();
    });
  });

  for (const btn of dom.tabButtons) {
    btn.addEventListener("click", () => switchTab(btn.dataset.tab));
  }

  dom.searchInput.addEventListener("input", () => {
    state.searchQuery = dom.searchInput.value;
    renderOverview();
  });

  dom.btnClearSearch.addEventListener("click", () => {
    dom.searchInput.value = "";
    state.searchQuery = "";
    renderOverview();
    dom.searchInput.focus();
  });

  dom.readScope.addEventListener("change", async () => {
    state.readScope = dom.readScope.value;
    await loadCookiesAndRender();
  });
  dom.sortMode.addEventListener("change", () => {
    state.sortMode = dom.sortMode.value;
    state.entries = sortEntries(state.entries);
    renderOverview();
  });
  dom.btnAddCookie.addEventListener("click", () => openCookieEditor(null));

  dom.btnCaptureSnapshot.addEventListener("click", async () => {
    const latest = await fetchSiteCookies(state.tabInfo, state.storeId, state.readScope);
    state.snapshot = await saveSnapshot(state.tabInfo.origin, latest, { storeId: state.storeId });
    state.lastDiff = null;
    renderDiffTab();
    showToast(`Đã chụp snapshot (${latest.length} cookie)`);
  });

  dom.btnCompareSnapshot.addEventListener("click", async () => {
    if (!state.snapshot) return;
    const latest = await fetchSiteCookies(state.tabInfo, state.storeId, state.readScope);
    state.lastDiff = diffSnapshots(state.snapshot, latest);
    await loadCookiesAndRender();
    showToast("Đã cập nhật kết quả so sánh");
  });

  dom.btnClearSnapshot.addEventListener("click", async () => {
    await clearSnapshot(state.tabInfo.origin, { storeId: state.storeId });
    state.snapshot = null;
    state.lastDiff = null;
    renderDiffTab();
    showToast("Đã xóa snapshot tạm");
  });

  dom.btnOpenPasteFromUnsupported.addEventListener("click", () => {
    showPanel("paste");
    refreshPastePreview();
    dom.pasteCookieInput.focus();
  });
  dom.btnOpenPasteFromPermission.addEventListener("click", () => {
    showPanel("paste");
    refreshPastePreview();
    dom.pasteCookieInput.focus();
  });
  dom.btnPasteBack.addEventListener("click", () => {
    showPanel(state.lastNonPastePanel || "unsupported");
  });

  dom.btnQuickCopySession.addEventListener("click", () => {
    copyCookiesFormatted(getFilteredEntries().map((entry) => entry.cookie), "session");
  });
  dom.btnQuickCopyHeader.addEventListener("click", () => {
    copyCookiesFormatted(getFilteredEntries().map((entry) => entry.cookie), "header");
  });
  dom.btnQuickCopyJson.addEventListener("click", () => {
    copyCookiesFormatted(getFilteredEntries().map((entry) => entry.cookie), "json");
  });
  dom.btnQuickCopyNetscape.addEventListener("click", () => {
    copyCookiesFormatted(getFilteredEntries().map((entry) => entry.cookie), "netscape");
  });

  dom.copyScope.addEventListener("change", () => {
    state.copyScope = dom.copyScope.value;
    renderToolsTab();
  });
  dom.btnCopySession.addEventListener("click", () => copyCookiesFormatted(getScopedCopyCookies(), "session"));
  dom.btnCopyHeader.addEventListener("click", () => copyCookiesFormatted(getScopedCopyCookies(), "header"));
  dom.btnCopyJson.addEventListener("click", () => copyCookiesFormatted(getScopedCopyCookies(), "json"));
  dom.btnCopyNetscape.addEventListener("click", () => copyCookiesFormatted(getScopedCopyCookies(), "netscape"));

  dom.pasteCookieInput.addEventListener("input", () => {
    if (!dom.pasteCookieInput.value.trim()) {
      state.pasteTargetUrlTouched = false;
    }
    refreshPastePreview();
  });
  dom.pasteTargetUrl.addEventListener("input", () => {
    const val = dom.pasteTargetUrl.value.trim();
    // Smart-route if user accidentally pastes a cookie payload into the URL field
    if (val && looksLikeCookiePayload(val)) {
      dom.pasteCookieInput.value = val;
      dom.pasteTargetUrl.value = "";
      state.pasteTargetUrlTouched = false;
      refreshPastePreview();
      showToast("Đã tự động chuyển dữ liệu cookie vào ô dán");
      return;
    }
    state.pasteTargetUrlTouched = val.length > 0;
    refreshPastePreview();
  });
  dom.btnPasteClipboard.addEventListener("click", handlePasteClipboard);
  dom.btnPasteClear.addEventListener("click", clearPasteForm);
  dom.btnApplyAndOpen.addEventListener("click", handleApplyPastedCookiesAndOpen);

  document.addEventListener("paste", (event) => {
    const pasteVisible =
      !dom.panelPaste.classList.contains("hidden") ||
      (!dom.panelMain.classList.contains("hidden") && state.activeTab === "tools");
    if (!pasteVisible) return;
    const active = document.activeElement;
    if (
      active === dom.pasteCookieInput ||
      active === dom.pasteTargetUrl ||
      active === dom.exportPassword ||
      active === dom.importPassword ||
      active === dom.searchInput ||
      (active && dom.editorModal.contains(active))
    ) {
      return;
    }
    const text = event.clipboardData?.getData("text") || "";
    if (!text.trim()) return;
    event.preventDefault();
    dom.pasteCookieInput.value = text;
    state.pasteTargetUrlTouched = false;
    refreshPastePreview();
    showToast("Đã dán dữ liệu cookie");
  });

  dom.btnCleanTracking.addEventListener("click", () => promptDeleteCategory("tracking"));
  dom.btnCleanPreferences.addEventListener("click", () => promptDeleteCategory("preferences"));
  dom.btnCleanOther.addEventListener("click", () => promptDeleteCategory("other"));
  dom.btnCleanSession.addEventListener("click", () => promptDeleteCategory("session"));

  dom.btnToggleExportPw.addEventListener("click", () => togglePasswordVisibility(dom.exportPassword, dom.btnToggleExportPw));
  dom.btnToggleImportPw.addEventListener("click", () => togglePasswordVisibility(dom.importPassword, dom.btnToggleImportPw));
  dom.btnExportJson.addEventListener("click", handleExportJson);

  dom.importFile.addEventListener("change", handleImportFileSelection);
  dom.btnImportJson.addEventListener("click", handleImportRestore);

  dom.editorSession.addEventListener("change", syncEditorExpiryVisibility);
  dom.editorCancel.addEventListener("click", closeCookieEditor);
  dom.editorForm.addEventListener("submit", handleSaveCookieEditor);
  dom.editorModal.addEventListener("click", (event) => {
    if (event.target === dom.editorModal) closeCookieEditor();
  });

  dom.confirmCancel.addEventListener("click", closeConfirmModal);
  dom.confirmOk.addEventListener("click", async () => {
    const fn = state.confirmAction;
    closeConfirmModal();
    if (typeof fn === "function") {
      await fn();
    }
  });
  dom.confirmModal.addEventListener("click", (event) => {
    if (event.target === dom.confirmModal) closeConfirmModal();
  });
  document.addEventListener("keydown", (event) => {
    if (event.key !== "Escape") return;
    if (!dom.editorModal.classList.contains("hidden")) {
      closeCookieEditor();
    } else if (!dom.confirmModal.classList.contains("hidden")) {
      closeConfirmModal();
    }
  });
}

async function init() {
  showPanel("loading");
  try {
    try {
      state.hasClipboardRead = await chrome.permissions.contains({ permissions: ["clipboardRead"] });
    } catch {
      state.hasClipboardRead = false;
    }

    const [activeTab] = await chrome.tabs.query({ active: true, currentWindow: true });
    state.tab = activeTab || null;
    state.isIncognito = Boolean(activeTab?.incognito);
    dom.incognitoBadge.classList.toggle("hidden", !state.isIncognito);
    if (activeTab) {
      state.storeId = await resolveCookieStoreId(activeTab);
    }

    const info = inspectTabUrl(activeTab?.url);
    state.tabInfo = info;

    if (!info.supported) {
      dom.activeOrigin.textContent = "Trang nội bộ / không hỗ trợ";
      dom.unsupportedReason.textContent = info.reason;
      if (isNewTabUrl(activeTab?.url)) {
        state.lastNonPastePanel = "unsupported";
        dom.pasteStandaloneNote.classList.remove("hidden");
        showPanel("paste");
        refreshPastePreview();
        dom.pasteCookieInput.focus();
        return;
      }
      dom.pasteStandaloneNote.classList.add("hidden");
      showPanel("unsupported");
      return;
    }

    dom.pasteStandaloneNote.classList.add("hidden");
    dom.activeOrigin.textContent = info.origin;
    dom.activeOrigin.title = info.origin;
    updateScopeOptionLabel();

    const hasPerm = await chrome.permissions.contains({ origins: info.siteOriginPatterns });
    if (!hasPerm) {
      dom.permissionOriginBox.textContent = info.siteOriginPatterns.join("  •  ");
      hideInlineStatus(dom.permissionStatus);
      showPanel("permission");
      return;
    }

    showPanel("main");
    await loadCookiesAndRender();
  } catch (err) {
    dom.activeOrigin.textContent = "Không thể khởi tạo";
    dom.unsupportedReason.textContent = err?.message || "Đã xảy ra lỗi khi đọc thông tin tab hiện tại.";
    showPanel("unsupported");
  }
}

bindEvents();
init();
