import test from "node:test";
import assert from "node:assert/strict";
import { CATEGORY_RULES, categorizeCookie, groupCookiesByCategory } from "../src/categorizer.js";

test("categorizeCookie classifies Session/Auth cookies accurately", () => {
  const sessionSamples = [
    { name: "connect.sid", domain: "app.local", value: "abc" },
    { name: "PHPSESSID", domain: "app.local", value: "abc" },
    { name: "auth_token", domain: "app.local", value: "xyz" },
    { name: "XSRF-TOKEN", domain: "app.local", value: "123" },
    { name: "__Host-next-auth.csrf-token", domain: "app.local", value: "123" },
    { name: "session_id", domain: "app.local", value: "abc" },
    {
      name: "opaque_name",
      domain: "app.local",
      value: "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U"
    }
  ];

  for (const cookie of sessionSamples) {
    assert.equal(
      categorizeCookie(cookie).category,
      "session",
      `Expected session for ${cookie.name}`
    );
  }
});

test("categorizeCookie classifies Tracking cookies accurately without false session match", () => {
  const trackingSamples = [
    { name: "_ga", domain: ".example.com", value: "GA1.1.123.456" },
    { name: "_ga_ABCDEF", domain: ".example.com", value: "GS1.1" },
    { name: "_gid", domain: ".example.com", value: "1" },
    { name: "_fbp", domain: ".example.com", value: "fb.1.1" },
    { name: "_gcl_au", domain: ".example.com", value: "1.1" },
    { name: "_clck", domain: ".example.com", value: "1" },
    { name: "_hjid", domain: ".example.com", value: "abc" },
    { name: "MUID", domain: ".bing.com", value: "xyz" },
    { name: "custom_tracker", domain: ".doubleclick.net", value: "xyz" }
  ];

  for (const cookie of trackingSamples) {
    assert.equal(
      categorizeCookie(cookie).category,
      "tracking",
      `Expected tracking for ${cookie.name} (${cookie.domain})`
    );
  }
});

test("categorizeCookie classifies Preferences and Other cookies", () => {
  assert.equal(categorizeCookie({ name: "lang", domain: "example.com", value: "vi" }).category, "preferences");
  assert.equal(categorizeCookie({ name: "site_theme", domain: "example.com", value: "dark" }).category, "preferences");
  assert.equal(categorizeCookie({ name: "currency", domain: "example.com", value: "VND" }).category, "preferences");
  assert.equal(categorizeCookie({ name: "OptanonConsent", domain: "example.com", value: "ok" }).category, "preferences");
  assert.equal(categorizeCookie({ name: "ab_bucket", domain: "example.com", value: "v2" }).category, "other");
});

test("session rules take priority over tracking domains", () => {
  const res = categorizeCookie({
    name: "auth_token",
    domain: ".facebook.com",
    value: "secret"
  });
  assert.equal(res.category, "session");
});

test("supports extensible custom rules and grouping", () => {
  const customRules = [
    {
      id: "custom-pref",
      category: "preferences",
      reason: "Custom rule",
      namePatterns: [/^my_layout_flag$/]
    },
    ...CATEGORY_RULES
  ];

  const grouped = groupCookiesByCategory(
    [
      { name: "my_layout_flag", domain: "example.com", value: "compact" },
      { name: "_ga", domain: "example.com", value: "1" },
      { name: "sid", domain: "example.com", value: "secret" },
      { name: "random", domain: "example.com", value: "1" }
    ],
    customRules
  );

  assert.equal(grouped.total, 4);
  assert.deepEqual(grouped.counts, {
    session: 1,
    tracking: 1,
    preferences: 1,
    other: 1
  });
});

test("Facebook and Instagram first-party cookies classify accurately instead of Tracking", () => {
  for (const name of ["c_user", "xs", "datr", "sb", "i_user", "presence"]) {
    assert.equal(
      categorizeCookie({ name, domain: ".facebook.com", value: "v" }, { pageDomain: "www.facebook.com" }).category,
      "session",
      `Expected Facebook first-party cookie ${name} to be session`
    );
  }
  assert.equal(
    categorizeCookie({ name: "fr", domain: ".facebook.com", value: "v" }, { pageDomain: "www.facebook.com" }).category,
    "tracking"
  );
  assert.equal(
    categorizeCookie({ name: "wd", domain: ".facebook.com", value: "1440x900" }, { pageDomain: "www.facebook.com" }).category,
    "preferences"
  );
  assert.equal(
    categorizeCookie({ name: "unknown_fb", domain: ".facebook.com", value: "1" }, { pageDomain: "www.facebook.com" }).category,
    "other"
  );

  for (const name of ["sessionid", "ds_user_id", "mid", "ig_did", "rur", "csrftoken", "datr"]) {
    assert.equal(
      categorizeCookie({ name, domain: ".instagram.com", value: "v" }, { pageDomain: "www.instagram.com" }).category,
      "session",
      `Expected Instagram first-party cookie ${name} to be session`
    );
  }
});

test("third-party social domain cookies classify as tracking on external websites", () => {
  assert.equal(
    categorizeCookie({ name: "c_custom", domain: ".facebook.com", value: "v" }, { pageDomain: "shop.example.com" }).category,
    "tracking"
  );
  assert.equal(
    categorizeCookie({ name: "tt_web", domain: ".tiktok.com", value: "v" }, { pageDomain: "news.example.com" }).category,
    "tracking"
  );
});

test("Google, YouTube, TikTok, X, GitHub, and Shopee auth cookies classify as session", () => {
  const samples = [
    { name: "SID", domain: ".google.com" },
    { name: "__Secure-1PSID", domain: ".youtube.com" },
    { name: "LOGIN_INFO", domain: ".youtube.com" },
    { name: "sessionid_ss", domain: ".tiktok.com" },
    { name: "sid_tt", domain: ".tiktok.com" },
    { name: "auth_token", domain: ".x.com" },
    { name: "ct0", domain: ".twitter.com" },
    { name: "user_session", domain: "github.com" },
    { name: "dotcom_user", domain: ".github.com" },
    { name: "SPC_EC", domain: ".shopee.vn" }
  ];

  for (const sample of samples) {
    assert.equal(
      categorizeCookie({ ...sample, value: "val" }, { pageDomain: sample.domain.replace(/^\./, "") }).category,
      "session",
      `Expected session for ${sample.name} on ${sample.domain}`
    );
  }
});
