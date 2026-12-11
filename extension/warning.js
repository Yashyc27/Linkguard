import { isSafeHttpUrl, normalizeApiResult } from "./shared.js";

const params = new URLSearchParams(window.location.search);
const checkId = params.get("id");

const rawQueryUrl = params.get("url") || "";
let currentUrl = isSafeHttpUrl(rawQueryUrl) ? rawQueryUrl : "";
let currentVerdictId = null;
let currentVerdict = "phishing";

const bannerEl = document.getElementById("banner");
const headlineEl = document.getElementById("headline");
const subheadEl = document.getElementById("subhead");
const domainEl = document.getElementById("domain-label");
const urlEl = document.getElementById("url-label");
const scoreEl = document.getElementById("score-pill");
const reasonsEl = document.getElementById("reasons-list");
const sandboxBox = document.getElementById("sandbox-box");
const sandboxStatus = document.getElementById("sandbox-status");
const proceedBtn = document.getElementById("btn-proceed");
const sandboxBtn = document.getElementById("btn-sandbox");
const backBtn = document.getElementById("btn-back");
const toggleReportBtn = document.getElementById("btn-toggle-report");
const reportForm = document.getElementById("report-form");
const reportNoteInput = document.getElementById("report-note");
const reportSubmitBtn = document.getElementById("btn-submit-report");
const reportFeedback = document.getElementById("report-feedback");

function renderPayload(url, payload) {
  const candidateUrl = url || payload?.url || "";
  currentUrl = isSafeHttpUrl(candidateUrl) ? candidateUrl : "";
  currentVerdictId = payload?.verdict_id || null;
  const norm = normalizeApiResult(payload);
  currentVerdict = norm.verdict;

  let bannerClass = "banner-phishing";
  if (norm.verdict === "safe") {
    bannerClass = "banner-safe";
  } else if (norm.verdict === "suspicious") {
    bannerClass = "banner-suspicious";
  }
  bannerEl.className = `banner ${bannerClass}`;
  headlineEl.textContent = norm.headline;

  if (norm.verdictSource === "blocklist") {
    subheadEl.textContent = "Your IT administrator blocked access to this address.";
  } else if (norm.verdict === "safe") {
    subheadEl.textContent = "After checking the destination safely, LinkGuard found no phishing indicators.";
  } else {
    subheadEl.textContent =
      "LinkGuard checked this destination before opening it so your sign-in details stay protected.";
  }

  let hostText = payload?.domain || "";
  if (!hostText && currentUrl) {
    try {
      hostText = new URL(currentUrl).hostname;
    } catch {
      hostText = currentUrl;
    }
  }
  domainEl.textContent = hostText || "Unknown site";
  urlEl.textContent = currentUrl || "Unavailable";
  scoreEl.textContent = `Risk score: ${Math.round(norm.score * 100)}% (${norm.badgeLabel})`;

  reasonsEl.innerHTML = "";
  const reasons = norm.reasons.length
    ? norm.reasons
    : [{ sentence: "This link matched high-risk phishing patterns." }];
  for (const r of reasons) {
    const li = document.createElement("li");
    li.textContent = r.sentence || String(r);
    reasonsEl.appendChild(li);
  }

  if (payload?.sandbox) {
    sandboxBox.classList.remove("hidden");
    const sbx = payload.sandbox;
    if (sbx.status === "completed") {
      const titlePart = sbx.title ? ` Page title: "${sbx.title}".` : "";
      sandboxStatus.textContent = `Checked safely in isolated browser.${titlePart}`;
    } else if (sbx.status === "blocked") {
      sandboxStatus.textContent = `Refused unsafe network fetch (${sbx.error}).`;
    } else {
      sandboxStatus.textContent = sbx.error || "Could not inspect page.";
    }
  }

  if (norm.allowBypass && isSafeHttpUrl(currentUrl)) {
    proceedBtn.classList.remove("hidden");
  } else {
    proceedBtn.classList.add("hidden");
  }
}

async function init() {
  if (checkId) {
    const key = `warn_${checkId}`;
    const stored = await chrome.storage.session.get(key);
    const entry = stored[key];
    if (entry) {
      await chrome.storage.session.remove(key).catch(() => {});
      renderPayload(entry.url, entry.payload);
      return;
    }
  }
  renderPayload(currentUrl, {
    verdict: "suspicious",
    score: 0.5,
    reasons: [{ sentence: "This navigation was interrupted by LinkGuard for safety verification." }],
  });
}

backBtn.addEventListener("click", () => {
  if (window.history.length > 1) {
    window.history.back();
  } else {
    window.close();
  }
});

sandboxBtn.addEventListener("click", () => {
  if (!currentUrl) return;
  sandboxBtn.disabled = true;
  sandboxBtn.textContent = "Inspecting safely…";
  chrome.runtime.sendMessage(
    { type: "CHECK_LINK", url: currentUrl, inspectPage: true, forceFresh: true },
    (response) => {
      sandboxBtn.disabled = false;
      sandboxBtn.textContent = "Inspect safely in sandbox";
      if (chrome.runtime.lastError) {
        sandboxBox.classList.remove("hidden");
        sandboxStatus.textContent = chrome.runtime.lastError.message;
        return;
      }
      if (response?.result) {
        renderPayload(currentUrl, response.result);
      } else if (response?.error) {
        sandboxBox.classList.remove("hidden");
        sandboxStatus.textContent = response.error;
      }
    }
  );
});

toggleReportBtn.addEventListener("click", () => {
  const willOpen = reportForm.classList.contains("hidden");
  reportForm.classList.toggle("hidden", !willOpen);
  toggleReportBtn.setAttribute("aria-expanded", String(willOpen));
  if (willOpen) {
    reportNoteInput.focus();
  }
});

reportForm.addEventListener("submit", (e) => {
  e.preventDefault();
  if (!currentUrl) return;
  reportSubmitBtn.disabled = true;
  reportFeedback.className = "feedback";
  reportFeedback.textContent = "Sending…";

  chrome.runtime.sendMessage(
    {
      type: "SUBMIT_REPORT",
      verdictId: currentVerdictId,
      url: currentUrl,
      reportedVerdict: currentVerdict,
      userNote: reportNoteInput.value,
    },
    (res) => {
      reportSubmitBtn.disabled = false;
      if (chrome.runtime.lastError) {
        reportFeedback.className = "feedback err";
        reportFeedback.textContent = chrome.runtime.lastError.message;
        return;
      }
      if (res?.ok) {
        reportFeedback.className = "feedback ok";
        reportFeedback.textContent = "Reported to your IT team. Thank you.";
        reportNoteInput.value = "";
      } else {
        reportFeedback.className = "feedback err";
        reportFeedback.textContent = res?.error || "Could not submit report.";
      }
    }
  );
});

let armedProceed = false;
proceedBtn.addEventListener("click", () => {
  if (!isSafeHttpUrl(currentUrl)) return;
  if (!armedProceed) {
    armedProceed = true;
    proceedBtn.textContent = "Confirm: open site (5-min bypass)";
    return;
  }
  proceedBtn.disabled = true;
  chrome.runtime.sendMessage({ type: "ALLOW_BYPASS", url: currentUrl }, () => {
    window.location.assign(currentUrl);
  });
});

init();
