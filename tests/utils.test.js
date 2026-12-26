import test from "node:test";
import assert from "node:assert/strict";
import {
  buildCookieUrl,
  buildOriginPattern,
  formatExpiration,
  formatSameSite,
  getCookieKey,
  getCookieOriginPattern,
  inspectTabUrl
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
