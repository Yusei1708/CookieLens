import test from "node:test";
import assert from "node:assert/strict";
import {
  buildSetCookieDetails,
  createBackupPayload,
  decryptBackup,
  encryptBackup,
  parseBackupFile
} from "../src/crypto.js";

const SAMPLE_COOKIES = [
  {
    name: "session_id",
    value: "s3cr3t-value",
    domain: "app.example.com",
    path: "/",
    secure: true,
    httpOnly: true,
    sameSite: "lax",
    hostOnly: true,
    session: true
  },
  {
    name: "_ga",
    value: "GA1.1.123.456",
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

test("plain backup payload round-trips through parseBackupFile", () => {
  const payload = createBackupPayload({ origin: "https://app.example.com", cookies: SAMPLE_COOKIES });
  const parsed = parseBackupFile(JSON.stringify(payload));
  assert.equal(parsed.encrypted, false);
  assert.equal(parsed.doc.count, 2);
  assert.equal(parsed.doc.cookies[0].name, "session_id");
  assert.match(parsed.doc.warning, /KHÔNG chia sẻ/);
});

test("encryptBackup and decryptBackup round-trip with random salt and IV", async () => {
  const payload = createBackupPayload({ origin: "https://app.example.com", cookies: SAMPLE_COOKIES });
  const enc1 = await encryptBackup(payload, "mat-khau-manh-123!", { iterations: 10000 });
  const enc2 = await encryptBackup(payload, "mat-khau-manh-123!", { iterations: 10000 });

  assert.equal(enc1.encrypted, true);
  assert.equal(enc1.kdf.name, "PBKDF2");
  assert.equal(enc1.cipher.name, "AES-GCM");
  assert.notEqual(enc1.kdf.salt, enc2.kdf.salt);
  assert.notEqual(enc1.cipher.iv, enc2.cipher.iv);
  assert.notEqual(enc1.ciphertext, enc2.ciphertext);

  const parsed = parseBackupFile(JSON.stringify(enc1));
  assert.equal(parsed.encrypted, true);

  const decrypted = await decryptBackup(parsed.doc, "mat-khau-manh-123!");
  assert.equal(decrypted.cookies.length, 2);
  assert.equal(decrypted.cookies[0].value, "s3cr3t-value");
  assert.equal(decrypted.cookies[1].domain, ".example.com");
});

test("decryptBackup rejects wrong password and tampered ciphertext", async () => {
  const payload = createBackupPayload({ origin: "https://app.example.com", cookies: SAMPLE_COOKIES });
  const enc = await encryptBackup(payload, "correct-pass", { iterations: 5000 });

  await assert.rejects(() => decryptBackup(enc, "wrong-pass"), /Mật khẩu không đúng/);

  const rawBytes = Buffer.from(enc.ciphertext, "base64");
  rawBytes[0] ^= 0xff;
  const tampered = { ...enc, ciphertext: rawBytes.toString("base64") };
  await assert.rejects(() => decryptBackup(tampered, "correct-pass"), /bị thay đổi/);
});

test("buildSetCookieDetails omits domain for hostOnly cookies and skips expired entries", () => {
  const nowMs = Date.UTC(2026, 0, 1);
  const hostOnlyRes = buildSetCookieDetails(SAMPLE_COOKIES[0], "0", nowMs);
  assert.equal(hostOnlyRes.expired, false);
  assert.equal("domain" in hostOnlyRes.details, false);
  assert.equal(hostOnlyRes.details.url, "https://app.example.com/");
  assert.equal(hostOnlyRes.details.storeId, "0");

  const domainRes = buildSetCookieDetails(SAMPLE_COOKIES[1], "1", nowMs);
  assert.equal(domainRes.expired, false);
  assert.equal(domainRes.details.domain, ".example.com");
  assert.equal(domainRes.details.url, "http://example.com/");
  assert.equal(domainRes.details.storeId, "1");

  const expiredRes = buildSetCookieDetails(
    { ...SAMPLE_COOKIES[1], expirationDate: 1000 },
    "0",
    nowMs
  );
  assert.equal(expiredRes.expired, true);
});

test("buildSetCookieDetails preserves partitionKey and normalizes SameSite=None and __Host-", () => {
  const nowMs = Date.UTC(2026, 0, 1);
  const partitioned = buildSetCookieDetails(
    {
      name: "__Host-auth",
      value: "v1",
      domain: ".example.com",
      path: "/sub",
      secure: false,
      httpOnly: true,
      sameSite: "no_restriction",
      hostOnly: false,
      session: true,
      partitionKey: { topLevelSite: "https://example.com", hasCrossSiteAncestor: false }
    },
    "0",
    nowMs
  );
  assert.equal(partitioned.expired, false);
  assert.equal(partitioned.details.secure, true);
  assert.equal(partitioned.details.path, "/");
  assert.equal(partitioned.details.url, "https://example.com/");
  assert.equal("domain" in partitioned.details, false);
  assert.deepEqual(partitioned.details.partitionKey, {
    topLevelSite: "https://example.com",
    hasCrossSiteAncestor: false
  });

  const unsafeNone = buildSetCookieDetails(
    {
      name: "legacy",
      value: "1",
      domain: "example.com",
      path: "/",
      secure: false,
      httpOnly: false,
      sameSite: "no_restriction",
      hostOnly: true,
      session: true
    },
    "0",
    nowMs
  );
  assert.equal(unsafeNone.details.sameSite, "unspecified");
});
