import test from "node:test";
import assert from "node:assert/strict";
import {
  clearSnapshot,
  diffSnapshots,
  loadSnapshot,
  saveSnapshot
} from "../src/diff.js";

function createMemorySessionStorage() {
  const map = new Map();
  return {
    async set(obj) {
      for (const [k, v] of Object.entries(obj)) {
        map.set(k, structuredClone(v));
      }
    },
    async get(key) {
      if (map.has(key)) {
        return { [key]: structuredClone(map.get(key)) };
      }
      return {};
    },
    async remove(key) {
      map.delete(key);
    }
  };
}

test("snapshot save/load/clear isolates origin and incognito storeId", async () => {
  const storage = createMemorySessionStorage();
  const cookiesRegular = [{ name: "sid", value: "r1", domain: "example.com", path: "/", secure: true, httpOnly: true, sameSite: "lax", hostOnly: true, session: true }];
  const cookiesIncog = [{ name: "sid", value: "i1", domain: "example.com", path: "/", secure: true, httpOnly: true, sameSite: "lax", hostOnly: true, session: true }];

  await saveSnapshot("https://example.com", cookiesRegular, { storeId: "0", storage });
  await saveSnapshot("https://example.com", cookiesIncog, { storeId: "1", storage });

  const regularSnap = await loadSnapshot("https://example.com", { storeId: "0", storage });
  const incogSnap = await loadSnapshot("https://example.com", { storeId: "1", storage });
  assert.equal(regularSnap.cookies[0].value, "r1");
  assert.equal(incogSnap.cookies[0].value, "i1");

  await clearSnapshot("https://example.com", { storeId: "0", storage });
  assert.equal(await loadSnapshot("https://example.com", { storeId: "0", storage }), null);
  assert.equal((await loadSnapshot("https://example.com", { storeId: "1", storage })).cookies[0].value, "i1");
});

test("diffSnapshots identifies added, removed, modified flags and unchanged cookies", () => {
  const before = {
    cookies: [
      { name: "same", value: "1", domain: "a.com", path: "/", secure: true, httpOnly: true, sameSite: "lax", hostOnly: true, session: true },
      { name: "gone", value: "old", domain: "a.com", path: "/", secure: true, httpOnly: false, sameSite: "lax", hostOnly: true, session: true },
      { name: "mod", value: "v1", domain: "a.com", path: "/", secure: true, httpOnly: false, sameSite: "unspecified", hostOnly: false, session: true }
    ]
  };

  const current = [
    { name: "same", value: "1", domain: "a.com", path: "/", secure: true, httpOnly: true, sameSite: "lax", hostOnly: true, session: true },
    { name: "added_one", value: "new", domain: "a.com", path: "/", secure: true, httpOnly: true, sameSite: "strict", hostOnly: true, session: true },
    { name: "mod", value: "v2", domain: "a.com", path: "/", secure: false, httpOnly: true, sameSite: "strict", hostOnly: true, session: false, expirationDate: 1900000000 }
  ];

  const diff = diffSnapshots(before, current);
  assert.equal(diff.unchangedCount, 1);
  assert.equal(diff.added.length, 1);
  assert.equal(diff.added[0].name, "added_one");
  assert.equal(diff.removed.length, 1);
  assert.equal(diff.removed[0].name, "gone");
  assert.equal(diff.modified.length, 1);
  assert.equal(diff.modified[0].after.name, "mod");

  const changedFields = diff.modified[0].changes.map((c) => c.field);
  assert.deepEqual(changedFields, ["value", "secure", "httpOnly", "sameSite", "expirationDate", "hostOnly"]);
});
