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
