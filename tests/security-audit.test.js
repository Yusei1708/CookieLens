import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, "..");

function readUtf8(relPath) {
  return fs.readFileSync(path.join(ROOT, relPath), "utf8");
}

test("manifest.json follows Manifest V3 least-privilege and strict CSP", () => {
  const manifest = JSON.parse(readUtf8("manifest.json"));
  assert.equal(manifest.manifest_version, 3);
  assert.deepEqual([...manifest.permissions].sort(), ["activeTab", "cookies", "storage"]);
  assert.deepEqual([...manifest.optional_permissions].sort(), ["clipboardRead"]);
  assert.deepEqual([...manifest.optional_host_permissions].sort(), ["http://*/*", "https://*/*"]);
  assert.equal(manifest.background?.service_worker, "background.js");
  assert.equal(manifest.background?.type, "module");
  assert.equal(manifest.host_permissions, undefined, "Must not declare host_permissions");
  assert.equal(JSON.stringify(manifest).includes("<all_urls>"), false, "Must not include <all_urls>");
  assert.match(manifest.content_security_policy.extension_pages, /script-src 'self'/);
  assert.match(manifest.content_security_policy.extension_pages, /connect-src 'none'/);
  assert.match(manifest.content_security_policy.extension_pages, /object-src 'none'/);
});

test("all declared extension icons are valid PNG files with exact dimensions", () => {
  const manifest = JSON.parse(readUtf8("manifest.json"));
  for (const [sizeKey, iconRelPath] of Object.entries(manifest.icons)) {
    const size = Number(sizeKey);
    const buf = fs.readFileSync(path.join(ROOT, iconRelPath));
    assert.equal(buf.subarray(0, 8).toString("hex"), "89504e470d0a1a0a", `${iconRelPath} must be valid PNG`);
    assert.equal(buf.readUInt32BE(16), size, `${iconRelPath} width mismatch`);
    assert.equal(buf.readUInt32BE(20), size, `${iconRelPath} height mismatch`);
  }
});

test("popup, background worker, and source files contain zero XSS sinks, remote requests, or persistent cookie storage", () => {
  const srcFiles = fs
    .readdirSync(path.join(ROOT, "src"))
    .filter((f) => f.endsWith(".js"))
    .map((f) => `src/${f}`);

  const targets = ["popup.html", "popup.js", "background.js", ...srcFiles];

  const forbiddenPatterns = [
    { re: /\binnerHTML\b/, name: "innerHTML" },
    { re: /\bouterHTML\b/, name: "outerHTML" },
    { re: /\binsertAdjacentHTML\b/, name: "insertAdjacentHTML" },
    { re: /\bdocument\.write\b/, name: "document.write" },
    { re: /\beval\s*\(/, name: "eval(" },
    { re: /\bnew\s+Function\b/, name: "new Function" },
    { re: /\bfetch\s*\(/, name: "fetch(" },
    { re: /\bXMLHttpRequest\b/, name: "XMLHttpRequest" },
    { re: /\bWebSocket\b/, name: "WebSocket" },
    { re: /\bsendBeacon\b/, name: "sendBeacon" },
    { re: /chrome\.storage\.local\b/, name: "chrome.storage.local" },
    { re: /chrome\.storage\.sync\b/, name: "chrome.storage.sync" },
    { re: /\bwindow\.(confirm|alert|prompt)\s*\(/, name: "window dialog" }
  ];

  for (const rel of targets) {
    const content = readUtf8(rel);
    for (const { re, name } of forbiddenPatterns) {
      assert.equal(re.test(content), false, `Forbidden pattern "${name}" found in ${rel}`);
    }
  }
});

test("popup.html has no inline scripts, remote assets, or inline event handlers, and includes privacy footer", () => {
  const html = readUtf8("popup.html");
  assert.equal(/<script(?![^>]*\bsrc=)[^>]*>/i.test(html), false, "No inline <script> allowed");
  assert.equal(/\son[a-z]+\s*=/i.test(html), false, "No inline event handlers allowed");
  assert.equal(/<(script|link|img)[^>]+(src|href)=["']https?:\/\//i.test(html), false, "No remote assets allowed");
  assert.ok(
    html.includes("Chỉ đọc và xử lý cục bộ trên trình duyệt — không gửi dữ liệu ra ngoài."),
    "Must include required Vietnamese privacy footer"
  );
  assert.ok(html.includes("Cho phép đọc cookie trang này"), "Must include permission button text");
});
