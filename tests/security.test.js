import test from "node:test";
import assert from "node:assert/strict";
import { evaluateCookieSecurity, summarizeSecurity } from "../src/security.js";

const NOW = Date.UTC(2026, 0, 1);
const NOW_SEC = NOW / 1000;

test("evaluateCookieSecurity rates hardened session cookie as ok (100)", () => {
  const res = evaluateCookieSecurity(
    {
      name: "__Host-session",
      domain: "app.example.com",
      path: "/",
      secure: true,
      httpOnly: true,
      hostOnly: true,
      sameSite: "lax",
      session: true
    },
    { pageProtocol: "https:", category: "session", nowMs: NOW }
  );

  assert.equal(res.level, "ok");
  assert.equal(res.score, 100);
  assert.equal(res.issues.length, 0);
});

test("evaluateCookieSecurity flags critical issues on session cookies", () => {
  const missingBoth = evaluateCookieSecurity(
    {
      name: "session_id",
      domain: "app.example.com",
      path: "/",
      secure: false,
      httpOnly: false,
      hostOnly: true,
      sameSite: "lax",
      session: true
    },
    { pageProtocol: "https:", category: "session", nowMs: NOW }
  );

  assert.equal(missingBoth.level, "critical");
  assert.ok(missingBoth.issues.some((i) => i.code === "session-no-httponly"));
  assert.ok(missingBoth.issues.some((i) => i.code === "session-no-secure"));
  assert.ok(missingBoth.score <= 30);
});

test("evaluateCookieSecurity flags SameSite=None without Secure as critical", () => {
  const res = evaluateCookieSecurity(
    {
      name: "pref",
      domain: "app.example.com",
      path: "/",
      secure: false,
      httpOnly: false,
      hostOnly: true,
      sameSite: "no_restriction",
      session: true
    },
    { pageProtocol: "http:", category: "preferences", nowMs: NOW }
  );

  assert.equal(res.level, "critical");
  assert.ok(res.issues.some((i) => i.code === "samesite-none-insecure"));
});

test("evaluateCookieSecurity flags long expiration, unspecified SameSite, and non-session insecure on HTTPS as warn", () => {
  const res = evaluateCookieSecurity(
    {
      name: "_ga",
      domain: ".example.com",
      path: "/",
      secure: false,
      httpOnly: false,
      hostOnly: false,
      sameSite: "unspecified",
      session: false,
      expirationDate: NOW_SEC + 400 * 86400
    },
    { pageProtocol: "https:", category: "tracking", nowMs: NOW }
  );

  assert.equal(res.level, "warn");
  assert.ok(res.issues.some((i) => i.code === "no-secure-https"));
  assert.ok(res.issues.some((i) => i.code === "samesite-unspecified"));
  assert.ok(res.issues.some((i) => i.code === "long-expiration"));
});

test("evaluateCookieSecurity enforces __Secure- and __Host- prefixes", () => {
  const securePrefix = evaluateCookieSecurity(
    { name: "__Secure-a", domain: "a.com", path: "/", secure: false, httpOnly: true, hostOnly: true, sameSite: "lax" },
    { pageProtocol: "http:", category: "other", nowMs: NOW }
  );
  assert.equal(securePrefix.level, "critical");
  assert.ok(securePrefix.issues.some((i) => i.code === "prefix-secure-violation"));

  const hostPrefix = evaluateCookieSecurity(
    { name: "__Host-a", domain: ".a.com", path: "/sub", secure: true, httpOnly: true, hostOnly: false, sameSite: "strict" },
    { pageProtocol: "https:", category: "other", nowMs: NOW }
  );
  assert.equal(hostPrefix.level, "critical");
  assert.ok(hostPrefix.issues.some((i) => i.code === "prefix-host-violation"));
});

test("evaluateCookieSecurity treats CSRF cookie without HttpOnly as warn instead of critical", () => {
  const res = evaluateCookieSecurity(
    {
      name: "XSRF-TOKEN",
      domain: "app.example.com",
      path: "/",
      secure: true,
      httpOnly: false,
      hostOnly: true,
      sameSite: "lax",
      session: true
    },
    { pageProtocol: "https:", category: "session", nowMs: NOW }
  );

  assert.equal(res.level, "warn");
  assert.ok(res.issues.some((i) => i.code === "csrf-readable"));
});

test("summarizeSecurity aggregates counts and average score", () => {
  const summary = summarizeSecurity([
    { level: "ok", score: 100 },
    { level: "warn", score: 76 },
    { level: "critical", score: 30 }
  ]);
  assert.deepEqual(summary, {
    total: 3,
    ok: 1,
    warn: 1,
    critical: 1,
    averageScore: 69
  });
});
