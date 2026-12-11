import { normalizeApiResult } from "./shared.js";

let serverOrigin = "http://127.0.0.1:8000";

const badgeEl = document.getElementById("status-badge");
const recentList = document.getElementById("recent-list");
const quickForm = document.getElementById("quick-form");
const quickUrl = document.getElementById("quick-url");
const quickSubmit = document.getElementById("quick-submit");
const quickResult = document.getElementById("quick-result");

function normalizeInputUrl(raw) {
  const trimmed = raw.trim();
  if (!trimmed) return "";
  if (/^[a-zA-Z][a-zA-Z0-9+.-]*:/.test(trimmed)) {
    return trimmed;
  }
  return `https://${trimmed}`;
}

chrome.runtime.sendMessage({ type: "GET_STATUS" }, (res) => {
  if (chrome.runtime.lastError || !res) {
    badgeEl.textContent = "Extension Error";
    badgeEl.className = "badge err";
    return;
  }
  serverOrigin = res.serverOrigin || serverOrigin;
  if (!res.settings?.apiKey) {
    badgeEl.textContent = "Needs API Key";
    badgeEl.className = "badge warn";
  } else if (res.health?.status === "ok") {
    badgeEl.textContent = `Active (${res.health.model_version || "ok"})`;
    badgeEl.className = "badge ok";
  } else {
    badgeEl.textContent = "Server Offline";
    badgeEl.className = "badge err";
  }

  recentList.innerHTML = "";
  const items = res.recentChecks || [];
  if (!items.length) {
    const li = document.createElement("li");
    li.className = "recent-item";
    li.textContent = "No links checked yet.";
    recentList.appendChild(li);
    return;
  }
  for (const item of items.slice(0, 5)) {
    const li = document.createElement("li");
    li.className = "recent-item";
    const dom = document.createElement("span");
    dom.className = "recent-domain";
    dom.textContent = item.domain || item.url;
    const tag = document.createElement("span");
    tag.className = "recent-verdict";
    const norm = normalizeApiResult(item);
    tag.textContent = `${norm.badgeLabel} (${Math.round((item.score || 0) * 100)}%)`;
    li.appendChild(dom);
    li.appendChild(tag);
    recentList.appendChild(li);
  }
});

quickForm.addEventListener("submit", (e) => {
  e.preventDefault();
  const url = normalizeInputUrl(quickUrl.value);
  if (!url) return;
  quickSubmit.disabled = true;
  quickResult.classList.remove("hidden");
  quickResult.textContent = "Checking…";

  chrome.runtime.sendMessage({ type: "CHECK_LINK", url, forceFresh: true }, (res) => {
    quickSubmit.disabled = false;
    if (chrome.runtime.lastError) {
      quickResult.textContent = chrome.runtime.lastError.message;
      return;
    }
    const data = res?.result;
    if (data) {
      const norm = normalizeApiResult(data);
      const reason = data.reasons?.[0]?.sentence || "";
      quickResult.textContent = `${norm.badgeLabel} (${Math.round(data.score * 100)}%): ${reason}`;
      return;
    }
    if (res?.reason === "unconfigured") {
      quickResult.textContent = "Open Settings to paste your Extension API key first.";
    } else if (res?.reason === "disabled") {
      quickResult.textContent = "Click protection is turned off in Settings.";
    } else if (res?.reason === "ignored_origin") {
      quickResult.textContent = "Local or internal addresses are skipped by LinkGuard.";
    } else if (res?.reason === "server_unreachable") {
      quickResult.textContent = `Could not reach LinkGuard server (${res.error || "offline"}).`;
    } else {
      quickResult.textContent = res?.error || "Could not verify link.";
    }
  });
});

document.getElementById("btn-admin").addEventListener("click", () => {
  chrome.tabs.create({ url: `${serverOrigin}/admin` });
});

document.getElementById("btn-options").addEventListener("click", () => {
  chrome.runtime.openOptionsPage();
});
