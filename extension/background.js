import {
  isBypassActive,
  isCacheEntryValid,
  isSafeHttpUrl,
  normalizeApiResult,
  normalizeServerUrl,
  shouldInterceptUrl,
} from "./shared.js";

const DEFAULT_SETTINGS = {
  serverUrl: "http://127.0.0.1:8000",
  apiKey: "",
  enabled: true,
  failMode: "open",
  autoSandbox: false,
};

const CACHE_TTL_MS = 60_000;
const BYPASS_TTL_MS = 5 * 60_000;
const CLICK_PASS_TTL_MS = 8_000;
const MAX_CACHE_ENTRIES = 256;

const memoryCache = new Map();
const approvedClicks = new Map();

function pruneExpiredMap(map, nowMs, maxSize) {
  for (const [k, val] of map.entries()) {
    const exp = typeof val === "number" ? val : val?.expiresAt;
    if (typeof exp !== "number" || nowMs >= exp) {
      map.delete(k);
    }
  }
  while (map.size > maxSize) {
    const firstKey = map.keys().next().value;
    map.delete(firstKey);
  }
}

async function getSettings() {
  const stored = await chrome.storage.local.get(Object.keys(DEFAULT_SETTINGS));
  return { ...DEFAULT_SETTINGS, ...stored };
}

async function getBypassMap() {
  const res = await chrome.storage.session.get("bypassMap");
  const map = res.bypassMap || {};
  const now = Date.now();
  let changed = false;
  for (const [k, exp] of Object.entries(map)) {
    if (typeof exp !== "number" || now >= exp) {
      delete map[k];
      changed = true;
    }
  }
  if (changed) {
    await chrome.storage.session.set({ bypassMap: map });
  }
  return map;
}

async function addBypass(url, ttlMs = BYPASS_TTL_MS) {
  if (!isSafeHttpUrl(url)) return;
  const map = await getBypassMap();
  map[url] = Date.now() + ttlMs;
  await chrome.storage.session.set({ bypassMap: map });
}

async function recordRecent(entry) {
  const res = await chrome.storage.local.get("recentChecks");
  const list = Array.isArray(res.recentChecks) ? res.recentChecks : [];
  list.unshift(entry);
  await chrome.storage.local.set({ recentChecks: list.slice(0, 12) });
}

async function callCheckApi(url, settings, inspectPage, bypassCache = false) {
  const origin = normalizeServerUrl(settings.serverUrl);
  const controller = new AbortController();
  const timeoutMs = inspectPage ? 10_000 : 4_000;
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const resp = await fetch(`${origin}/api/v1/check`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "X-API-Key": settings.apiKey,
      },
      body: JSON.stringify({
        url,
        inspect_page: Boolean(inspectPage),
        bypass_cache: Boolean(bypassCache),
        source: "extension",
      }),
      signal: controller.signal,
    });
    if (!resp.ok) {
      const body = await resp.json().catch(() => ({}));
      throw new Error(body.detail || `Server returned HTTP ${resp.status}`);
    }
    return await resp.json();
  } catch (err) {
    if (err?.name === "AbortError") {
      throw new Error(`Verification timed out after ${Math.round(timeoutMs / 1000)}s`);
    }
    throw err;
  } finally {
    clearTimeout(timer);
  }
}

async function evaluateLink(url, { inspectPage = false, forceFresh = false } = {}) {
  const settings = await getSettings();
  if (!settings.enabled) {
    return { action: "allow", reason: "disabled" };
  }
  const serverOrigin = normalizeServerUrl(settings.serverUrl);
  if (!shouldInterceptUrl(url, serverOrigin)) {
    return { action: "allow", reason: "ignored_origin" };
  }

  const now = Date.now();
  pruneExpiredMap(memoryCache, now, MAX_CACHE_ENTRIES);
  pruneExpiredMap(approvedClicks, now, MAX_CACHE_ENTRIES);

  const bypassMap = await getBypassMap();
  if (!forceFresh && isBypassActive(bypassMap, url, now)) {
    return { action: "allow", reason: "bypass" };
  }

  if (!settings.apiKey) {
    if (settings.failMode === "closed") {
      return await buildWarningResponse(url, {
        verdict: "suspicious",
        verdict_source: "extension",
        score: 0.5,
        reasons: [
          {
            sentence:
              "LinkGuard is not paired with an Extension API key yet. Open Extension Settings to configure your key.",
          },
        ],
      });
    }
    return { action: "allow", reason: "unconfigured" };
  }

  const useSandbox = Boolean(inspectPage || settings.autoSandbox);
  const cacheKey = `${url}|${useSandbox}`;
  if (!forceFresh) {
    const cached = memoryCache.get(cacheKey);
    if (isCacheEntryValid(cached, now)) {
      return await formatDecision(url, cached.data);
    }
  }

  try {
    const payload = await callCheckApi(url, settings, useSandbox, forceFresh);
    memoryCache.set(cacheKey, { expiresAt: now + CACHE_TTL_MS, data: payload });
    await recordRecent({
      url: payload.canonical_url || url,
      domain: payload.domain,
      verdict: payload.verdict,
      score: payload.score,
      checkedAt: new Date().toISOString(),
    });
    return await formatDecision(url, payload);
  } catch (err) {
    if (settings.failMode === "closed") {
      return await buildWarningResponse(url, {
        verdict: "suspicious",
        verdict_source: "extension",
        score: 0.5,
        reasons: [
          {
            sentence: `LinkGuard could not reach the verification server (${err.message}). Continue only if you trust this link.`,
          },
        ],
      });
    }
    return { action: "allow", reason: "server_unreachable", error: err.message };
  }
}

async function buildWarningResponse(url, payload) {
  const id = crypto.randomUUID();
  await chrome.storage.session.set({
    [`warn_${id}`]: {
      id,
      url,
      payload,
      createdAt: Date.now(),
    },
  });
  return {
    action: "warn",
    checkId: id,
    warningUrl: chrome.runtime.getURL(`warning.html?id=${encodeURIComponent(id)}`),
    result: payload,
  };
}

async function formatDecision(url, payload) {
  const norm = normalizeApiResult(payload);
  if (norm.shouldWarn) {
    return await buildWarningResponse(url, payload);
  }
  approvedClicks.set(url, Date.now() + CLICK_PASS_TTL_MS);
  return { action: "allow", result: payload };
}

chrome.webNavigation.onBeforeNavigate.addListener(async (details) => {
  if (details.frameId !== 0) return;
  const url = details.url;
  const now = Date.now();
  const approvedAt = approvedClicks.get(url);
  if (typeof approvedAt === "number" && now < approvedAt) {
    approvedClicks.delete(url);
    return;
  }

  const decision = await evaluateLink(url);
  if (decision.action === "warn") {
    chrome.tabs.update(details.tabId, { url: decision.warningUrl });
  }
});

chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  (async () => {
    if (message?.type === "CHECK_LINK") {
      const decision = await evaluateLink(message.url, {
        inspectPage: Boolean(message.inspectPage),
        forceFresh: Boolean(message.forceFresh),
      });
      if (decision.action === "warn" && message.navigateOnWarn && sender?.tab?.id) {
        if (message.openNewTab) {
          await chrome.tabs.create({ url: decision.warningUrl, openerTabId: sender.tab.id });
        } else {
          await chrome.tabs.update(sender.tab.id, { url: decision.warningUrl });
        }
      } else if (
        decision.action === "allow" &&
        message.navigateOnAllow &&
        message.openNewTab &&
        sender?.tab?.id &&
        isSafeHttpUrl(message.url)
      ) {
        await chrome.tabs.create({ url: message.url, openerTabId: sender.tab.id });
      }
      sendResponse(decision);
      return;
    }

    if (message?.type === "ALLOW_BYPASS") {
      await addBypass(message.url);
      if (isSafeHttpUrl(message.url)) {
        approvedClicks.set(message.url, Date.now() + CLICK_PASS_TTL_MS);
      }
      sendResponse({ ok: true });
      return;
    }

    if (message?.type === "SUBMIT_REPORT") {
      const settings = await getSettings();
      const origin = normalizeServerUrl(settings.serverUrl);
      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), 5_000);
      try {
        const resp = await fetch(`${origin}/api/v1/reports`, {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            "X-API-Key": settings.apiKey,
          },
          body: JSON.stringify({
            verdict_id: message.verdictId || null,
            url: message.url,
            reported_verdict: message.reportedVerdict || "phishing",
            user_note: message.userNote || "",
          }),
          signal: controller.signal,
        });
        if (!resp.ok) {
          const body = await resp.json().catch(() => ({}));
          throw new Error(body.detail || `Server returned HTTP ${resp.status}`);
        }
        sendResponse({ ok: true, data: await resp.json() });
      } finally {
        clearTimeout(timer);
      }
      return;
    }

    if (message?.type === "GET_STATUS") {
      const settings = await getSettings();
      const origin = normalizeServerUrl(settings.serverUrl);
      const recentRes = await chrome.storage.local.get("recentChecks");
      let health = null;
      let healthError = null;
      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), 4_000);
      try {
        const resp = await fetch(`${origin}/health`, { signal: controller.signal });
        if (resp.ok) {
          health = await resp.json();
        } else {
          healthError = `HTTP ${resp.status}`;
        }
      } catch (err) {
        healthError = err?.name === "AbortError" ? "Request timed out" : err.message;
      } finally {
        clearTimeout(timer);
      }
      sendResponse({
        settings,
        serverOrigin: origin,
        health,
        healthError,
        recentChecks: recentRes.recentChecks || [],
      });
      return;
    }

    sendResponse({ error: "Unknown message type" });
  })().catch((err) => {
    sendResponse({ error: err.message || String(err) });
  });
  return true;
});
