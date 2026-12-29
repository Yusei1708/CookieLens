/**
 * Lightweight Manifest V3 background service worker for CookieLens.
 * Handles ephemeral paste-and-open handoff so that when Chrome's host permission
 * dialog closes the popup, the cookies are still applied and the target tab opens.
 * Pending jobs are stored ONLY in chrome.storage.session with a short TTL and
 * deleted immediately before execution.
 */
import { buildCookieUrl, getCookieKey, inspectTabUrl, normalizePartitionKey } from "./src/utils.js";
import { buildSetCookieDetails } from "./src/crypto.js";

const PENDING_OPEN_KEY = "cookielens_pending_open";
const PENDING_TTL_MS = 120000;

let runningPending = false;

async function safeGetAllCookies(query) {
  try {
    return await chrome.cookies.getAll({ ...query, partitionKey: {} });
  } catch {
    return chrome.cookies.getAll(query);
  }
}

async function fetchDomainCookies(targetInfo, storeId) {
  const merged = new Map();
  const addList = (list) => {
    for (const cookie of list || []) {
      merged.set(getCookieKey(cookie), cookie);
    }
  };

  if (targetInfo.registrableDomain) {
    const [byDomain, byUrl] = await Promise.all([
      safeGetAllCookies({ domain: targetInfo.registrableDomain, storeId }),
      safeGetAllCookies({ url: targetInfo.url.href, storeId })
    ]);
    addList(byDomain);
    addList(byUrl);
  } else {
    addList(await safeGetAllCookies({ url: targetInfo.url.href, storeId }));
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

async function applyCookiesAndOpenTab(job) {
  if (!job || typeof job !== "object") {
    return { ok: false, error: "Dữ liệu tác vụ không hợp lệ." };
  }

  const targetInfo = inspectTabUrl(job.targetUrl);
  if (!targetInfo.supported) {
    return { ok: false, error: targetInfo.reason || "URL trang web đích không hợp lệ." };
  }

  const cookiesToApply = Array.isArray(job.cookies) ? job.cookies : [];
  if (cookiesToApply.length === 0) {
    return { ok: false, error: "Không có cookie nào để áp dụng." };
  }

  const storeId = String(job.storeId ?? "0");
  let clearedCount = 0;

  if (job.clearExisting) {
    const existing = await fetchDomainCookies(targetInfo, storeId);
    for (const oldCookie of existing) {
      try {
        const removed = await removeSingleCookie(oldCookie, storeId);
        if (removed) clearedCount++;
      } catch {
        // Best-effort cleanup before applying fresh session cookies
      }
    }
  }

  let restored = 0;
  let skippedExpired = 0;
  let failed = 0;
  const errorNotes = [];

  for (const cookie of cookiesToApply) {
    const prepared = buildSetCookieDetails(cookie, storeId);
    if (prepared.expired) {
      skippedExpired++;
      continue;
    }
    try {
      const saved = await chrome.cookies.set(prepared.details);
      if (saved) {
        restored++;
      } else {
        failed++;
        if (errorNotes.length < 2) {
          errorNotes.push(`${cookie.name}: trình duyệt từ chối ghi cookie`);
        }
      }
    } catch (err) {
      failed++;
      if (errorNotes.length < 2) {
        errorNotes.push(`${cookie.name}: ${err?.message || "lỗi"}`);
      }
    }
  }

  if (restored === 0 && skippedExpired === 0 && failed > 0) {
    return { ok: false, clearedCount, restored, skippedExpired, failed, errorNotes };
  }

  try {
    if (job.openNewTab || !job.tabId) {
      await chrome.tabs.create({ url: targetInfo.url.href, active: true });
    } else {
      await chrome.tabs.update(job.tabId, { url: targetInfo.url.href });
    }
  } catch (err) {
    return {
      ok: false,
      clearedCount,
      restored,
      skippedExpired,
      failed,
      errorNotes: [...errorNotes, `Mở tab thất bại: ${err?.message || "lỗi"}`]
    };
  }

  return { ok: true, clearedCount, restored, skippedExpired, failed, errorNotes };
}

async function consumePendingJob({ requirePermissionCheck = true } = {}) {
  if (runningPending) {
    return { ok: true, skipped: true };
  }
  runningPending = true;
  try {
    const stored = await chrome.storage.session.get(PENDING_OPEN_KEY);
    const job = stored ? stored[PENDING_OPEN_KEY] : null;
    if (!job) {
      return { ok: false, missing: true };
    }

    if (typeof job.createdAt !== "number" || Date.now() - job.createdAt > PENDING_TTL_MS) {
      await chrome.storage.session.remove(PENDING_OPEN_KEY);
      return { ok: false, expired: true };
    }

    if (requirePermissionCheck && Array.isArray(job.requiredOrigins) && job.requiredOrigins.length > 0) {
      const hasAll = await chrome.permissions.contains({ origins: job.requiredOrigins });
      if (!hasAll) {
        return { ok: false, pendingPermission: true };
      }
    }

    // Delete BEFORE executing to guarantee idempotency across onAdded + onMessage
    await chrome.storage.session.remove(PENDING_OPEN_KEY);
    return await applyCookiesAndOpenTab(job);
  } finally {
    runningPending = false;
  }
}

chrome.permissions.onAdded.addListener(() => {
  consumePendingJob({ requirePermissionCheck: true }).catch(() => {});
});

chrome.runtime.onMessage.addListener((message, _sender, sendResponse) => {
  if (!message || typeof message !== "object") return false;

  if (message.type === "COOKIELENS_APPLY_AND_OPEN") {
    chrome.storage.session
      .remove(PENDING_OPEN_KEY)
      .then(() => applyCookiesAndOpenTab(message.job))
      .then((res) => sendResponse(res))
      .catch((err) => sendResponse({ ok: false, error: err?.message || "Lỗi xử lý cookie." }));
    return true;
  }

  if (message.type === "COOKIELENS_CONSUME_PENDING") {
    consumePendingJob({ requirePermissionCheck: true })
      .then((res) => sendResponse(res))
      .catch((err) => sendResponse({ ok: false, error: err?.message || "Lỗi xử lý tác vụ chờ." }));
    return true;
  }

  return false;
});
