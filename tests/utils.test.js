import test from "node:test";
import assert from "node:assert/strict";
import {
  buildCookieUrl,
  buildOriginPattern,
  buildSiteOriginPatterns,
  formatCookiePair,
  formatCookiesAsHeader,
  formatCookiesAsJson,
  formatCookiesAsNetscape,
  formatExpiration,
  formatSameSite,
  getCookieKey,
  getCookieOriginPattern,
  getCookieSiteOriginPatterns,
  getRegistrableDomain,
  inspectTabUrl,
  isNewTabUrl,
  normalizePartitionKey,
  normalizeTargetUrlInput
} from "../src/utils.js";

test("inspectTabUrl supports valid http and https pages and strips port from originPattern", () => {
  const httpsRes = inspectTabUrl("https://app.example.com:8443/dashboard?a=1");
  assert.equal(httpsRes.supported, true);
  assert.equal(httpsRes.origin, "https://app.example.com:8443");
  assert.equal(httpsRes.originPattern, "https://app.example.com/*");
  assert.equal(httpsRes.protocol, "https:");
  assert.equal(httpsRes.hostname, "app.example.com");

  const localRes = inspectTabUrl("http://localhost:3000/login");
  assert.equal(localRes.supported, true);
  assert.equal(localRes.originPattern, "http://localhost/*");
});

test("inspectTabUrl rejects restricted browser pages safely", () => {
  const restricted = [
    undefined,
    "",
    "chrome://extensions/",
    "chrome-extension://abcdefghijklmnop/popup.html",
    "edge://settings/",
    "about:blank",
    "file:///tmp/index.html",
    "https://chromewebstore.google.com/detail/example",
    "https://chrome.google.com/webstore/detail/example",
    "not-a-valid-url"
  ];

  for (const url of restricted) {
    const res = inspectTabUrl(url);
    assert.equal(res.supported, false, `Expected unsupported for: ${String(url)}`);
    assert.equal(typeof res.reason, "string");
    assert.ok(res.reason.length > 0);
  }
});

test("buildOriginPattern rejects non-http(s) protocols", () => {
  assert.throws(() => buildOriginPattern("chrome://settings"));
});

test("buildCookieUrl and getCookieOriginPattern handle leading dot and scheme", () => {
  assert.equal(
    buildCookieUrl({ domain: ".example.com", path: "/app", secure: true }),
    "https://example.com/app"
  );
  assert.equal(
    buildCookieUrl({ domain: "sub.example.com", path: "api", secure: false }),
    "http://sub.example.com/api"
  );
  assert.equal(
    getCookieOriginPattern({ domain: ".example.com", secure: true }),
    "https://example.com/*"
  );
});

test("getCookieKey builds collision-free composite keys", () => {
  const k1 = getCookieKey({ name: "sid", domain: ".example.com", path: "/" });
  const k2 = getCookieKey({ name: "sid", domain: "example.com", path: "/" });
  const k3 = getCookieKey({ name: "sid", domain: ".example.com", path: "/admin" });
  assert.notEqual(k1, k2);
  assert.notEqual(k1, k3);
});

test("formatExpiration and formatSameSite return Vietnamese labels", () => {
  assert.equal(formatExpiration({ session: true }), "Phiên (đóng trình duyệt)");
  assert.equal(formatExpiration({ expirationDate: 100 }, 500_000), "Đã hết hạn");
  assert.match(formatExpiration({ expirationDate: 1_000_000 }, 999_000_000), /phút|giờ/);
  assert.equal(formatSameSite("no_restriction"), "None");
  assert.equal(formatSameSite("lax"), "Lax");
  assert.equal(formatSameSite("strict"), "Strict");
  assert.equal(formatSameSite("unspecified"), "Mặc định (Unspecified)");
});

test("formatCookiePair and formatCookiesAsHeader format cookies accurately", () => {
  const cookies = [
    { name: "sid", value: "abc123" },
    { name: "lang", value: "vi" }
  ];
  assert.equal(formatCookiePair(cookies[0]), "sid=abc123");
  assert.equal(formatCookiesAsHeader(cookies), "sid=abc123; lang=vi");
  assert.equal(formatCookiesAsHeader([]), "");
  assert.equal(formatCookiesAsHeader([{ name: "", value: "x" }, { name: "ok", value: "1" }]), "ok=1");
});

test("formatCookiesAsJson outputs clean normalized cookie objects", () => {
  const jsonText = formatCookiesAsJson([
    {
      name: "sid",
      value: "s1",
      domain: "app.example.com",
      path: "api",
      secure: true,
      httpOnly: true,
      sameSite: "lax",
      hostOnly: true,
      session: true,
      storeId: "0"
    },
    {
      name: "pref",
      value: "dark",
      domain: ".example.com",
      path: "/",
      secure: false,
      httpOnly: false,
      hostOnly: false,
      session: false,
      expirationDate: 1900000000.5
    }
  ]);

  const parsed = JSON.parse(jsonText);
  assert.equal(parsed.length, 2);
  assert.equal(parsed[0].path, "/api");
  assert.equal("storeId" in parsed[0], false);
  assert.equal("expirationDate" in parsed[0], false);
  assert.equal(parsed[1].sameSite, "unspecified");
  assert.equal(parsed[1].expirationDate, 1900000000.5);
});

test("formatCookiesAsNetscape produces valid 7-column output and sanitizes tabs/newlines", () => {
  const text = formatCookiesAsNetscape([
    {
      name: "sid",
      value: "val\twith\nbreaks\r",
      domain: ".app.example.com",
      path: "/",
      secure: true,
      hostOnly: true,
      session: true
    },
    {
      name: "_ga",
      value: "GA1.1.1.2",
      domain: "example.com",
      path: "/sub",
      secure: false,
      hostOnly: false,
      session: false,
      expirationDate: 1900000000.9
    }
  ]);

  const lines = text.split("\n");
  assert.equal(lines[0], "# Netscape HTTP Cookie File");
  assert.equal(lines[1], "# Generated locally by CookieLens");
  assert.equal(lines.length, 4);

  const cols1 = lines[2].split("\t");
  assert.equal(cols1.length, 7);
  assert.deepEqual(cols1, ["app.example.com", "FALSE", "/", "TRUE", "0", "sid", "val with breaks "]);

  const cols2 = lines[3].split("\t");
  assert.equal(cols2.length, 7);
  assert.deepEqual(cols2, [".example.com", "TRUE", "/sub", "FALSE", "1900000000", "_ga", "GA1.1.1.2"]);
});

test("getRegistrableDomain handles subdomains, multi-part suffixes, IPs, and localhost", () => {
  assert.equal(getRegistrableDomain("www.facebook.com"), "facebook.com");
  assert.equal(getRegistrableDomain("m.instagram.com"), "instagram.com");
  assert.equal(getRegistrableDomain(".facebook.com"), "facebook.com");
  assert.equal(getRegistrableDomain("shop.example.com.vn"), "example.com.vn");
  assert.equal(getRegistrableDomain("www.bbc.co.uk"), "bbc.co.uk");
  assert.equal(getRegistrableDomain("localhost"), "localhost");
  assert.equal(getRegistrableDomain("127.0.0.1"), "127.0.0.1");
  assert.equal(getRegistrableDomain("[::1]"), "[::1]");
});

test("buildSiteOriginPatterns and getCookieSiteOriginPatterns generate wildcard patterns for registrable domains", () => {
  assert.deepEqual(buildSiteOriginPatterns("https://www.facebook.com/home"), [
    "https://*.facebook.com/*",
    "http://*.facebook.com/*"
  ]);
  assert.deepEqual(buildSiteOriginPatterns("http://localhost:3000/app"), [
    "https://localhost/*",
    "http://localhost/*"
  ]);
  assert.deepEqual(buildSiteOriginPatterns("http://127.0.0.1:8080/"), [
    "https://127.0.0.1/*",
    "http://127.0.0.1/*"
  ]);

  const tabInfo = inspectTabUrl("https://www.instagram.com/explore/");
  assert.equal(tabInfo.registrableDomain, "instagram.com");
  assert.deepEqual(tabInfo.siteOriginPatterns, [
    "https://*.instagram.com/*",
    "http://*.instagram.com/*"
  ]);

  assert.deepEqual(getCookieSiteOriginPatterns({ domain: ".facebook.com", secure: true }), [
    "https://*.facebook.com/*",
    "http://*.facebook.com/*"
  ]);
  assert.deepEqual(getCookieSiteOriginPatterns({ domain: "localhost", secure: false }), [
    "http://localhost/*"
  ]);
});

test("getCookieKey distinguishes CHIPS partitioned cookies from unpartitioned cookies", () => {
  const unpart = getCookieKey({ name: "c", domain: ".facebook.com", path: "/" });
  const part1 = getCookieKey({
    name: "c",
    domain: ".facebook.com",
    path: "/",
    partitionKey: { topLevelSite: "https://example.com", hasCrossSiteAncestor: true }
  });
  const part2 = getCookieKey({
    name: "c",
    domain: ".facebook.com",
    path: "/",
    partitionKey: { topLevelSite: "https://example.com", hasCrossSiteAncestor: false }
  });
  assert.notEqual(unpart, part1);
  assert.notEqual(part1, part2);
  assert.equal(normalizePartitionKey(null), undefined);
  assert.equal(normalizePartitionKey({}), undefined);
});

test("normalizeTargetUrlInput handles bare domains and preserves unsafe schemes for rejection", () => {
  assert.equal(normalizeTargetUrlInput("facebook.com"), "https://facebook.com");
  assert.equal(normalizeTargetUrlInput("www.instagram.com/explore"), "https://www.instagram.com/explore");
  assert.equal(normalizeTargetUrlInput("localhost:3000/app"), "http://localhost:3000/app");
  assert.equal(normalizeTargetUrlInput("127.0.0.1:8080"), "http://127.0.0.1:8080");
  assert.equal(normalizeTargetUrlInput("https://example.com"), "https://example.com");
  assert.equal(normalizeTargetUrlInput("javascript:alert(1)"), "javascript:alert(1)");
  assert.equal(normalizeTargetUrlInput("chrome://settings"), "chrome://settings");
  assert.equal(normalizeTargetUrlInput("   "), "");
});

test("isNewTabUrl detects browser New Tab and blank pages accurately", () => {
  assert.equal(isNewTabUrl("chrome://newtab/"), true);
  assert.equal(isNewTabUrl("chrome://newtab"), true);
  assert.equal(isNewTabUrl("edge://newtab/"), true);
  assert.equal(isNewTabUrl("about:blank"), true);
  assert.equal(isNewTabUrl(""), true);
  assert.equal(isNewTabUrl("chrome://extensions/"), false);
  assert.equal(isNewTabUrl("https://www.facebook.com/"), false);
});

