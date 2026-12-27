/**
 * Ephemeral Cookie Diff engine backed by chrome.storage.session.
 * Snapshots are isolated per (storeId, origin) so Incognito and regular tabs never mix.
 */
import { formatExpiration, formatSameSite, getCookieKey, normalizeCookiePath, normalizePartitionKey } from "./utils.js";

export const SNAPSHOT_KEY_PREFIX = "cookielens_snapshot::";

const COMPARED_FIELDS = [
  { key: "value", label: "Giá trị" },
  { key: "secure", label: "Secure" },
  { key: "httpOnly", label: "HttpOnly" },
  { key: "sameSite", label: "SameSite" },
  { key: "expirationDate", label: "Hết hạn" },
  { key: "hostOnly", label: "HostOnly" }
];

function getDefaultSessionStorage() {
  if (typeof chrome !== "undefined" && chrome.storage && chrome.storage.session) {
    return chrome.storage.session;
  }
  throw new Error("chrome.storage.session không khả dụng trong môi trường hiện tại.");
}

/**
 * Generates the chrome.storage.session key for a snapshot.
 *
 * @param {string} origin
 * @param {string} [storeId="0"]
 * @returns {string}
 */
export function getSnapshotStorageKey(origin, storeId = "0") {
  return `${SNAPSHOT_KEY_PREFIX}${String(storeId)}::${String(origin)}`;
}

/**
 * Normalizes a Chrome cookie object for consistent snapshot storage and comparison.
 *
 * @param {object} cookie
 * @returns {object}
 */
export function serializeCookieForSnapshot(cookie) {
  const hasExp =
    !cookie?.session &&
    typeof cookie?.expirationDate === "number" &&
    Number.isFinite(cookie.expirationDate);

  const entry = {
    name: String(cookie?.name ?? ""),
    value: String(cookie?.value ?? ""),
    domain: String(cookie?.domain ?? ""),
    path: normalizeCookiePath(cookie?.path),
    secure: Boolean(cookie?.secure),
    httpOnly: Boolean(cookie?.httpOnly),
    sameSite: cookie?.sameSite || "unspecified",
    expirationDate: hasExp ? Math.round(cookie.expirationDate) : null,
    hostOnly: Boolean(cookie?.hostOnly),
    session: Boolean(cookie?.session || !hasExp),
    storeId: String(cookie?.storeId ?? "0")
  };

  const pk = normalizePartitionKey(cookie?.partitionKey);
  if (pk) {
    entry.partitionKey = pk;
  }

  return entry;
}

/**
 * Creates a snapshot structure from the current cookies of an origin.
 *
 * @param {string} origin
 * @param {Array<object>} cookies
 * @param {{ storeId?: string, capturedAt?: string }} [options]
 * @returns {{ version: number, origin: string, storeId: string, capturedAt: string, cookies: Array<object> }}
 */
export function createSnapshot(
  origin,
  cookies,
  { storeId = "0", capturedAt = new Date().toISOString() } = {}
) {
  return {
    version: 1,
    origin: String(origin),
    storeId: String(storeId),
    capturedAt,
    cookies: (cookies || []).map(serializeCookieForSnapshot)
  };
}

/**
 * Saves a snapshot temporarily in chrome.storage.session.
 *
 * @param {string} origin
 * @param {Array<object>} cookies
 * @param {{ storeId?: string, storage?: object, capturedAt?: string }} [options]
 * @returns {Promise<object>}
 */
export async function saveSnapshot(origin, cookies, { storeId = "0", storage, capturedAt } = {}) {
  const targetStorage = storage ?? getDefaultSessionStorage();
  const key = getSnapshotStorageKey(origin, storeId);
  const snapshot = createSnapshot(origin, cookies, { storeId, capturedAt });
  await targetStorage.set({ [key]: snapshot });
  return snapshot;
}

/**
 * Loads the saved snapshot for an origin/storeId from chrome.storage.session.
 *
 * @param {string} origin
 * @param {{ storeId?: string, storage?: object }} [options]
 * @returns {Promise<object|null>}
 */
export async function loadSnapshot(origin, { storeId = "0", storage } = {}) {
  const targetStorage = storage ?? getDefaultSessionStorage();
  const key = getSnapshotStorageKey(origin, storeId);
  const result = await targetStorage.get(key);
  const snapshot = result ? result[key] : null;
  if (!snapshot || !Array.isArray(snapshot.cookies)) {
    return null;
  }
  return snapshot;
}

/**
 * Removes the saved snapshot for an origin/storeId from chrome.storage.session.
 *
 * @param {string} origin
 * @param {{ storeId?: string, storage?: object }} [options]
 * @returns {Promise<void>}
 */
export async function clearSnapshot(origin, { storeId = "0", storage } = {}) {
  const targetStorage = storage ?? getDefaultSessionStorage();
  const key = getSnapshotStorageKey(origin, storeId);
  await targetStorage.remove(key);
}

function formatDiffFieldValue(field, val) {
  if (field === "secure" || field === "httpOnly" || field === "hostOnly") {
    return val ? "Bật" : "Tắt";
  }
  if (field === "sameSite") {
    return formatSameSite(val);
  }
  if (field === "expirationDate") {
    if (val === null || val === undefined) {
      return "Phiên (đóng trình duyệt)";
    }
    return formatExpiration({ session: false, expirationDate: val });
  }
  if (val === "") return "(rỗng)";
  return String(val);
}

function fieldsEqual(field, beforeVal, afterVal) {
  if (field === "expirationDate") {
    if (beforeVal === null && afterVal === null) return true;
    if (beforeVal === null || afterVal === null) return false;
    return Math.abs(beforeVal - afterVal) <= 1;
  }
  return beforeVal === afterVal;
}

/**
 * Compares a previously saved snapshot against current cookies (keyed by name + domain + path).
 *
 * @param {{ cookies: Array<object> }} beforeSnapshot
 * @param {Array<object>} currentCookies
 * @returns {{
 *   added: Array<object>,
 *   removed: Array<object>,
 *   modified: Array<{ key: string, before: object, after: object, changes: Array<{ field: string, label: string, before: string, after: string }> }>,
 *   unchangedCount: number,
 *   beforeCount: number,
 *   afterCount: number,
 *   comparedAt: string
 * }}
 */
export function diffSnapshots(beforeSnapshot, currentCookies) {
  const beforeList = (beforeSnapshot?.cookies || []).map(serializeCookieForSnapshot);
  const afterList = (currentCookies || []).map(serializeCookieForSnapshot);

  const beforeMap = new Map();
  for (const cookie of beforeList) {
    beforeMap.set(getCookieKey(cookie), cookie);
  }

  const afterMap = new Map();
  for (const cookie of afterList) {
    afterMap.set(getCookieKey(cookie), cookie);
  }

  const added = [];
  const removed = [];
  const modified = [];
  let unchangedCount = 0;

  for (const [key, afterCookie] of afterMap.entries()) {
    const beforeCookie = beforeMap.get(key);
    if (!beforeCookie) {
      added.push(afterCookie);
      continue;
    }

    const changes = [];
    for (const { key: field, label } of COMPARED_FIELDS) {
      if (!fieldsEqual(field, beforeCookie[field], afterCookie[field])) {
        changes.push({
          field,
          label,
          before: formatDiffFieldValue(field, beforeCookie[field]),
          after: formatDiffFieldValue(field, afterCookie[field])
        });
      }
    }

    if (changes.length > 0) {
      modified.push({
        key,
        before: beforeCookie,
        after: afterCookie,
        changes
      });
    } else {
      unchangedCount++;
    }
  }

  for (const [key, beforeCookie] of beforeMap.entries()) {
    if (!afterMap.has(key)) {
      removed.push(beforeCookie);
    }
  }

  const sortByName = (a, b) => a.name.localeCompare(b.name) || a.domain.localeCompare(b.domain);
  added.sort(sortByName);
  removed.sort(sortByName);
  modified.sort((a, b) => sortByName(a.after, b.after));

  return {
    added,
    removed,
    modified,
    unchangedCount,
    beforeCount: beforeList.length,
    afterCount: afterList.length,
    comparedAt: new Date().toISOString()
  };
}
