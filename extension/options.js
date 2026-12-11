import { normalizeServerUrl } from "./shared.js";

const form = document.getElementById("settings-form");
const statusEl = document.getElementById("status");
const saveBtn = document.getElementById("btn-save");
const testBtn = document.getElementById("btn-test");

const fields = {
  serverUrl: document.getElementById("serverUrl"),
  apiKey: document.getElementById("apiKey"),
  failMode: document.getElementById("failMode"),
  autoSandbox: document.getElementById("autoSandbox"),
  enabled: document.getElementById("enabled"),
};

function showStatus(ok, text) {
  statusEl.className = `status ${ok ? "ok" : "err"}`;
  statusEl.textContent = text;
}

chrome.storage.local.get(
  {
    serverUrl: "http://127.0.0.1:8000",
    apiKey: "",
    failMode: "open",
    autoSandbox: false,
    enabled: true,
  },
  (stored) => {
    fields.serverUrl.value = stored.serverUrl;
    fields.apiKey.value = stored.apiKey;
    fields.failMode.value = stored.failMode;
    fields.autoSandbox.checked = Boolean(stored.autoSandbox);
    fields.enabled.checked = Boolean(stored.enabled);
  }
);

form.addEventListener("submit", async (e) => {
  e.preventDefault();
  saveBtn.disabled = true;
  try {
    const serverUrl = normalizeServerUrl(fields.serverUrl.value);
    fields.serverUrl.value = serverUrl;
    await chrome.storage.local.set({
      serverUrl,
      apiKey: fields.apiKey.value.trim(),
      failMode: fields.failMode.value,
      autoSandbox: fields.autoSandbox.checked,
      enabled: fields.enabled.checked,
    });
    showStatus(true, "Settings saved.");
  } finally {
    saveBtn.disabled = false;
  }
});

testBtn.addEventListener("click", async () => {
  const origin = normalizeServerUrl(fields.serverUrl.value);
  const key = fields.apiKey.value.trim();
  if (!key) {
    showStatus(false, "Paste your Extension API key first.");
    return;
  }
  testBtn.disabled = true;
  testBtn.textContent = "Testing…";
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 5_000);
  try {
    const resp = await fetch(`${origin}/api/v1/check`, {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-API-Key": key },
      body: JSON.stringify({ url: "https://www.google.com/", source: "extension" }),
      signal: controller.signal,
    });
    if (!resp.ok) {
      const body = await resp.json().catch(() => ({}));
      showStatus(false, `Authentication failed (${resp.status}): ${body.detail || "Check API key"}`);
      return;
    }
    const data = await resp.json();
    showStatus(true, `Connected. Active model: ${data.model_version}`);
  } catch (err) {
    const msg = err?.name === "AbortError" ? "Connection timed out after 5s" : err.message;
    showStatus(false, `Could not reach ${origin}: ${msg}`);
  } finally {
    clearTimeout(timer);
    testBtn.disabled = false;
    testBtn.textContent = "Test connection";
  }
});
