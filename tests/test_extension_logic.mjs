import assert from "node:assert/strict";
import test from "node:test";

import {
  isBypassActive,
  isCacheEntryValid,
  isSafeHttpUrl,
  normalizeApiResult,
  normalizeServerUrl,
  shouldInterceptUrl,
} from "../extension/shared.js";

test("shouldInterceptUrl only checks external http/https URLs and skips server origin and loopback", () => {
  assert.equal(shouldInterceptUrl("https://evil.xyz/login", "http://127.0.0.1:8000"), true);
  assert.equal(shouldInterceptUrl("http://198.51.100.42/owa", "http://127.0.0.1:8000"), true);
  assert.equal(shouldInterceptUrl("http://127.0.0.1:8000/admin", "http://127.0.0.1:8000"), false);
  assert.equal(shouldInterceptUrl("http://localhost:3000/inbox", "http://127.0.0.1:8000"), false);
  assert.equal(shouldInterceptUrl("chrome://extensions", "http://127.0.0.1:8000"), false);
  assert.equal(shouldInterceptUrl("chrome-extension://abc/warning.html", "http://127.0.0.1:8000"), false);
  assert.equal(shouldInterceptUrl("mailto:sec@acme.com", "http://127.0.0.1:8000"), false);
});

test("isSafeHttpUrl and normalizeServerUrl reject non-HTTP schemes", () => {
  assert.equal(isSafeHttpUrl("https://example.com/login"), true);
  assert.equal(isSafeHttpUrl("http://example.com"), true);
  assert.equal(isSafeHttpUrl("javascript:alert(1)"), false);
  assert.equal(isSafeHttpUrl("data:text/html,hi"), false);
  assert.equal(isSafeHttpUrl(""), false);

  assert.equal(normalizeServerUrl("https://guard.acme.com/"), "https://guard.acme.com");
  assert.equal(normalizeServerUrl("javascript:alert(1)"), "http://127.0.0.1:8000");
  assert.equal(normalizeServerUrl("ftp://files.acme.com"), "http://127.0.0.1:8000");
});

test("isCacheEntryValid respects TTL expiration", () => {
  const entry = { expiresAt: 10_000, data: { verdict: "safe" } };
  assert.equal(isCacheEntryValid(entry, 9_999), true);
  assert.equal(isCacheEntryValid(entry, 10_000), false);
});

test("isBypassActive validates exact URL and expiry", () => {
  const map = { "https://suspicious.example/": 20_000 };
  assert.equal(isBypassActive(map, "https://suspicious.example/", 19_000), true);
  assert.equal(isBypassActive(map, "https://suspicious.example/", 20_001), false);
  assert.equal(isBypassActive(map, "https://other.example/", 19_000), false);
});

test("normalizeApiResult flags phishing and suspicious verdicts for warning page", () => {
  const blocked = normalizeApiResult({
    verdict: "phishing",
    verdict_source: "blocklist",
    score: 1.0,
    reasons: [{ sentence: "Blocked by IT." }],
  });
  assert.equal(blocked.shouldWarn, true);
  assert.equal(blocked.allowBypass, false);
  assert.equal(blocked.headline, "Blocked by your IT administrator");

  const modelPhish = normalizeApiResult({
    verdict: "phishing",
    verdict_source: "model",
    score: 0.91,
    reasons: [{ sentence: "Mimics PayPal." }],
  });
  assert.equal(modelPhish.shouldWarn, true);
  assert.equal(modelPhish.allowBypass, true);
  assert.match(modelPhish.headline, /^Hold on/);

  const warned = normalizeApiResult({
    verdict: "suspicious",
    verdict_source: "model",
    score: 0.58,
    reasons: [{ sentence: "Suspicious domain ending." }],
  });
  assert.equal(warned.shouldWarn, true);
  assert.equal(warned.allowBypass, true);
  assert.match(warned.headline, /^Caution/);
});
