import test from "node:test";
import assert from "node:assert/strict";
import { decodeCookieValue } from "../src/decoder.js";

test("decodeCookieValue decodes URL-encoded text and keeps raw", () => {
  const raw = encodeURIComponent("xin chào thế giới & a=1");
  const res = decodeCookieValue(raw);
  assert.equal(res.changed, true);
  assert.equal(res.decoded, "xin chào thế giới & a=1");
  assert.deepEqual(res.steps, ["URL-decode"]);
});

test("decodeCookieValue decodes UTF-8 Base64 and Base64URL accurately", () => {
  const original = "người dùng: Việt Nam ✓";
  const b64 = Buffer.from(original, "utf8").toString("base64");
  const res = decodeCookieValue(b64);
  assert.equal(res.changed, true);
  assert.equal(res.decoded, original);
  assert.deepEqual(res.steps, ["Base64"]);

  const originalUrl = "người dùng: Việt Nam? ✓";
  const b64url = Buffer.from(originalUrl, "utf8").toString("base64url");
  const resUrl = decodeCookieValue(b64url);
  assert.equal(resUrl.changed, true);
  assert.equal(resUrl.decoded, originalUrl);
  assert.deepEqual(resUrl.steps, ["Base64URL"]);
});

test("decodeCookieValue decodes nested URL-encoded Base64 JSON", () => {
  const json = JSON.stringify({ user: "thang", role: "admin", lang: "vi" });
  const nested = encodeURIComponent(Buffer.from(json, "utf8").toString("base64"));
  assert.ok(nested.includes("%"), "Test input should contain URL percent-encoding");
  const res = decodeCookieValue(nested);
  assert.equal(res.changed, true);
  assert.equal(res.isJson, true);
  assert.deepEqual(res.steps, ["URL-decode", "Base64", "JSON"]);
  assert.deepEqual(JSON.parse(res.decoded), { user: "thang", role: "admin", lang: "vi" });
});

test("decodeCookieValue decodes Base64URL JSON containing URL-safe symbols", () => {
  const json = JSON.stringify({ user: "Thắng?", note: "a>b" });
  const b64url = Buffer.from(json, "utf8").toString("base64url");
  const res = decodeCookieValue(b64url);
  assert.equal(res.changed, true);
  assert.equal(res.isJson, true);
  assert.deepEqual(res.steps, ["Base64URL", "JSON"]);
  assert.deepEqual(JSON.parse(res.decoded), { user: "Thắng?", note: "a>b" });
});

test("decodeCookieValue decodes JWT payload locally", () => {
  const header = Buffer.from(JSON.stringify({ alg: "HS256", typ: "JWT" })).toString("base64url");
  const payload = Buffer.from(JSON.stringify({ sub: "42", name: "Minh" })).toString("base64url");
  const token = `${header}.${payload}.signature_part`;

  const res = decodeCookieValue(token);
  assert.equal(res.changed, true);
  assert.equal(res.isJwt, true);
  assert.equal(res.isJson, true);
  assert.deepEqual(res.steps, ["JWT"]);
  const parsed = JSON.parse(res.decoded);
  assert.equal(parsed.payload.name, "Minh");
  assert.match(parsed._note, /không xác thực chữ ký/i);
});

test("decodeCookieValue keeps plain text and hex strings unchanged", () => {
  for (const sample of ["hello", "abcdef0123456789", "true", "12345678", "darkmode"]) {
    const res = decodeCookieValue(sample);
    assert.equal(res.changed, false, `Expected unchanged for ${sample}`);
    assert.equal(res.decoded, sample);
  }
});

test("decodeCookieValue guards against oversized input and XSS payloads", () => {
  const huge = "A".repeat(70000);
  const resHuge = decodeCookieValue(huge);
  assert.equal(resHuge.changed, false);
  assert.equal(resHuge.truncated, true);

  const xss = encodeURIComponent("<img src=x onerror=alert(1)>");
  const resXss = decodeCookieValue(xss);
  assert.equal(resXss.decoded, "<img src=x onerror=alert(1)>");
});

test("decodeCookieValue respects maxDepth limit", () => {
  let val = '{"a":1}';
  for (let i = 0; i < 6; i++) {
    val = Buffer.from(val, "utf8").toString("base64");
  }
  const res = decodeCookieValue(val, { maxDepth: 2 });
  assert.equal(res.steps.length, 2);
});
