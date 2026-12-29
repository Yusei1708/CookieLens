import test from "node:test";
import assert from "node:assert/strict";
import {
  SESSION_BUNDLE_FORMAT,
  formatCookiesAsSessionBundle,
  inferTargetUrlFromCookies,
  looksLikeCookiePayload,
  parsePastedCookies
} from "../src/transfer.js";
import { createBackupPayload, encryptBackup } from "../src/crypto.js";

const SAMPLE_COOKIES = [
  {
    name: "session_id",
    value: "s3cr3t-123",
    domain: "app.example.com",
    path: "/",
    secure: true,
    httpOnly: true,
    sameSite: "lax",
    hostOnly: true,
    session: true
  },
  {
    name: "pref",
    value: "dark",
    domain: ".example.com",
    path: "/",
    secure: false,
    httpOnly: false,
    sameSite: "unspecified",
    hostOnly: false,
    session: false,
    expirationDate: 1900000000
  }
];

test("formatCookiesAsSessionBundle round-trips cleanly through parsePastedCookies", () => {
  const bundleText = formatCookiesAsSessionBundle({
    url: "https://app.example.com/dashboard?tab=1",
    origin: "https://app.example.com",
    cookies: SAMPLE_COOKIES,
    copiedAt: "2026-12-27T05:00:00.000Z"
  });

  const rawBundle = JSON.parse(bundleText);
  assert.equal(rawBundle.format, SESSION_BUNDLE_FORMAT);
  assert.equal(rawBundle.url, "https://app.example.com/dashboard?tab=1");
  assert.equal(rawBundle.count, 2);

  const parsed = parsePastedCookies(bundleText);
  assert.equal(parsed.format, "cookielens-session");
  assert.equal(parsed.targetUrl, "https://app.example.com/dashboard?tab=1");
  assert.equal(parsed.cookies.length, 2);
  assert.equal(parsed.cookies[0].httpOnly, true);
  assert.equal(parsed.cookies[0].secure, true);
  assert.equal(parsed.cookies[0].sameSite, "lax");
  assert.equal(parsed.cookies[1].hostOnly, false);
  assert.equal(parsed.cookies[1].expirationDate, 1900000000);
});

test("parsePastedCookies handles plain CookieLens backup and rejects encrypted backup", async () => {
  const plainPayload = createBackupPayload({
    origin: "https://app.example.com",
    cookies: SAMPLE_COOKIES
  });
  const parsedPlain = parsePastedCookies(JSON.stringify(plainPayload));
  assert.equal(parsedPlain.format, "cookielens-backup");
  assert.equal(parsedPlain.targetUrl, "https://app.example.com/");
  assert.equal(parsedPlain.cookies.length, 2);

  const encryptedPayload = await encryptBackup(plainPayload, "secret-pass", { iterations: 5000 });
  assert.throws(
    () => parsePastedCookies(JSON.stringify(encryptedPayload)),
    /AES-GCM.*Nhập & Khôi phục từ JSON/
  );
});

test("parsePastedCookies parses plain JSON array and infers target URL", () => {
  const parsed = parsePastedCookies(JSON.stringify(SAMPLE_COOKIES));
  assert.equal(parsed.format, "json");
  assert.equal(parsed.targetUrl, "https://app.example.com/");
  assert.equal(parsed.cookies.length, 2);
});

test("parsePastedCookies parses Netscape cookies.txt including #HttpOnly_ prefix", () => {
  const netscape = [
    "# Netscape HTTP Cookie File",
    "# Generated locally by CookieLens",
    "#HttpOnly_app.example.com\tFALSE\t/\tTRUE\t0\tsid\tabc123",
    ".example.com\tTRUE\t/sub\tFALSE\t1900000000\tlang\tvi"
  ].join("\n");

  const parsed = parsePastedCookies(netscape);
  assert.equal(parsed.format, "netscape");
  assert.equal(parsed.targetUrl, "https://app.example.com/");
  assert.equal(parsed.cookies.length, 2);
  assert.equal(parsed.cookies[0].httpOnly, true);
  assert.equal(parsed.cookies[0].hostOnly, true);
  assert.equal(parsed.cookies[0].secure, true);
  assert.equal(parsed.cookies[0].session, true);
  assert.equal(parsed.cookies[1].httpOnly, false);
  assert.equal(parsed.cookies[1].hostOnly, false);
  assert.equal(parsed.cookies[1].expirationDate, 1900000000);
});

test("parsePastedCookies parses HTTP Cookie header with and without fallbackUrl", () => {
  const withoutUrl = parsePastedCookies("Cookie: a=1; b=two=three");
  assert.equal(withoutUrl.format, "header");
  assert.equal(withoutUrl.needsTargetUrl, true);
  assert.equal(withoutUrl.targetUrl, "");
  assert.equal(withoutUrl.cookies.length, 2);
  assert.equal(withoutUrl.cookies[1].value, "two=three");

  const withUrl = parsePastedCookies("a=1; b=2", "http://localhost:3000/app");
  assert.equal(withUrl.needsTargetUrl, false);
  assert.equal(withUrl.targetUrl, "http://localhost:3000/app");
  assert.equal(withUrl.cookies[0].domain, "localhost");
  assert.equal(withUrl.cookies[0].secure, false);
});

test("parsePastedCookies rejects empty/invalid inputs and unsafe schemes", () => {
  assert.throws(() => parsePastedCookies("   "));
  assert.throws(() => parsePastedCookies("{bad json"));
  assert.throws(() => parsePastedCookies("not-a-cookie"));
  assert.throws(() =>
    formatCookiesAsSessionBundle({ url: "javascript:alert(1)", cookies: SAMPLE_COOKIES })
  );
  assert.throws(() =>
    formatCookiesAsSessionBundle({ url: "chrome://settings", cookies: SAMPLE_COOKIES })
  );

  const bundleWithBadUrl = JSON.stringify({
    format: SESSION_BUNDLE_FORMAT,
    version: 1,
    url: "javascript:alert(1)",
    cookies: [{ name: "a", value: "1", domain: "example.com" }]
  });
  const parsed = parsePastedCookies(bundleWithBadUrl);
  assert.equal(parsed.targetUrl, "https://example.com/");
});

test("inferTargetUrlFromCookies uses http for insecure localhost and https otherwise", () => {
  assert.equal(
    inferTargetUrlFromCookies([{ name: "dev", domain: "localhost", secure: false, hostOnly: true }]),
    "http://localhost/"
  );
  assert.equal(
    inferTargetUrlFromCookies([{ name: "sid", domain: ".example.com", secure: true, hostOnly: false }]),
    "https://example.com/"
  );
});

test("session bundle preserves CHIPS partitionKey across copy and paste", () => {
  const bundleText = formatCookiesAsSessionBundle({
    url: "https://www.facebook.com/",
    cookies: [
      {
        name: "c_user",
        value: "10001",
        domain: ".facebook.com",
        path: "/",
        secure: true,
        httpOnly: false,
        sameSite: "no_restriction",
        hostOnly: false,
        session: true,
        partitionKey: { topLevelSite: "https://facebook.com", hasCrossSiteAncestor: false }
      }
    ]
  });
  const parsed = parsePastedCookies(bundleText);
  assert.deepEqual(parsed.cookies[0].partitionKey, {
    topLevelSite: "https://facebook.com",
    hasCrossSiteAncestor: false
  });
});

test("formatCookiesAsSessionBundle outputs compact 1-line JSON", () => {
  const bundleText = formatCookiesAsSessionBundle({
    url: "https://www.facebook.com/",
    cookies: SAMPLE_COOKIES
  });
  assert.equal(bundleText.includes("\n"), false);
  assert.equal(bundleText.includes("\r"), false);
  const parsed = parsePastedCookies(bundleText);
  assert.equal(parsed.targetUrl, "https://www.facebook.com/");
  assert.equal(parsed.cookies.length, 2);
});

test("parsePastedCookies supports markdown code fences, combined URL+Header lines, and bare domain fallback", () => {
  const fenced = "```json\n" + JSON.stringify(SAMPLE_COOKIES) + "\n```";
  const parsedFenced = parsePastedCookies(fenced);
  assert.equal(parsedFenced.format, "json");
  assert.equal(parsedFenced.cookies.length, 2);

  const combined = "https://www.facebook.com/\nc_user=10001; xs=abc%3Adef";
  const parsedCombined = parsePastedCookies(combined);
  assert.equal(parsedCombined.format, "header");
  assert.equal(parsedCombined.targetUrl, "https://www.facebook.com/");
  assert.equal(parsedCombined.cookies.length, 2);
  assert.equal(parsedCombined.cookies[0].domain, "www.facebook.com");

  const bareFallback = parsePastedCookies("a=1; b=2", "facebook.com");
  assert.equal(bareFallback.targetUrl, "https://facebook.com/");
  assert.equal(bareFallback.cookies[0].domain, "facebook.com");

  const localFallback = parsePastedCookies("a=1; b=2", "localhost:3000/test");
  assert.equal(localFallback.targetUrl, "http://localhost:3000/test");
});

test("looksLikeCookiePayload distinguishes cookie data from plain URLs", () => {
  assert.equal(looksLikeCookiePayload("https://www.facebook.com/"), false);
  assert.equal(looksLikeCookiePayload("facebook.com"), false);
  assert.equal(looksLikeCookiePayload('{"format":"cookielens-session"}'), true);
  assert.equal(looksLikeCookiePayload("Cookie: a=1; b=2"), true);
  assert.equal(looksLikeCookiePayload("c_user=1; xs=2"), true);
  assert.equal(looksLikeCookiePayload("https://www.facebook.com/\nc_user=1; xs=2"), true);
});
