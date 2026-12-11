export function isSafeHttpUrl(rawUrl) {
  if (!rawUrl || typeof rawUrl !== "string") return false;
  try {
    const parsed = new URL(rawUrl.trim());
    return parsed.protocol === "http:" || parsed.protocol === "https:";
  } catch {
    return false;
  }
}

export function normalizeServerUrl(serverUrl) {
  const trimmed = (serverUrl || "http://127.0.0.1:8000").trim().replace(/\/+$/, "");
  try {
    const parsed = new URL(trimmed);
    if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
      return "http://127.0.0.1:8000";
    }
    return parsed.origin;
  } catch {
    return "http://127.0.0.1:8000";
  }
}

export function shouldInterceptUrl(rawUrl, serverOrigin) {
  if (!isSafeHttpUrl(rawUrl)) return false;
  const parsed = new URL(rawUrl.trim());
  const host = parsed.hostname.toLowerCase();
  if (host === "localhost" || host === "127.0.0.1" || host === "[::1]" || host === "::1") {
    return false;
  }
  const normalizedServer = normalizeServerUrl(serverOrigin);
  return parsed.origin !== normalizedServer;
}

export function isCacheEntryValid(entry, nowMs = Date.now()) {
  return Boolean(entry && typeof entry.expiresAt === "number" && nowMs < entry.expiresAt);
}

export function isBypassActive(bypassMap, rawUrl, nowMs = Date.now()) {
  if (!bypassMap || !rawUrl) return false;
  const expiresAt = bypassMap[rawUrl];
  return typeof expiresAt === "number" && nowMs < expiresAt;
}

export function normalizeApiResult(payload) {
  const verdict = payload?.verdict || "safe";
  const verdictSource = payload?.verdict_source || "model";
  const score = typeof payload?.score === "number" ? payload.score : 0;
  const reasons = Array.isArray(payload?.reasons) ? payload.reasons : [];
  const shouldWarn = verdict === "phishing" || verdict === "suspicious";
  const allowBypass = verdictSource !== "blocklist";

  let headline = "This link appears safe";
  let badgeLabel = "Safe";
  if (verdictSource === "blocklist") {
    headline = "Blocked by your IT administrator";
    badgeLabel = "Blocked";
  } else if (verdict === "phishing") {
    headline = "Hold on: this link looks like a phishing page";
    badgeLabel = "Likely Phishing";
  } else if (verdict === "suspicious") {
    headline = "Caution: this link looks suspicious";
    badgeLabel = "Suspicious";
  }

  return {
    verdict,
    verdictSource,
    score,
    reasons,
    shouldWarn,
    allowBypass,
    headline,
    badgeLabel,
  };
}
