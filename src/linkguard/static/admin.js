document.addEventListener("DOMContentLoaded", () => {
  const navToggle = document.querySelector("[data-nav-toggle]");
  const sidebar = document.querySelector("[data-sidebar]");
  if (navToggle && sidebar) {
    const syncNavState = (open) => {
      sidebar.classList.toggle("open", open);
      navToggle.setAttribute("aria-expanded", String(open));
    };

    navToggle.addEventListener("click", () => {
      syncNavState(!sidebar.classList.contains("open"));
    });

    document.addEventListener("keydown", (event) => {
      if (event.key === "Escape" && sidebar.classList.contains("open")) {
        syncNavState(false);
        navToggle.focus();
      }
    });
  }

  document.querySelectorAll("[data-toggle-detail]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const targetId = btn.getAttribute("data-toggle-detail");
      const row = targetId ? document.getElementById(targetId) : null;
      if (row) {
        row.classList.toggle("hidden");
        const expanded = !row.classList.contains("hidden");
        btn.setAttribute("aria-expanded", String(expanded));
        btn.textContent = expanded ? "Hide details" : "Show details";
      }
    });
  });

  document.querySelectorAll('form[method="post"]').forEach((form) => {
    form.addEventListener("submit", (event) => {
      const submitter = event.submitter || form.querySelector('button[type="submit"], input[type="submit"]');
      const confirmMsg =
        (submitter && submitter.getAttribute("data-confirm")) ||
        form.getAttribute("data-confirm");
      if (confirmMsg && !window.confirm(confirmMsg)) {
        event.preventDefault();
        return;
      }

      if (submitter && !submitter.disabled) {
        const loadingText = submitter.getAttribute("data-loading-text");
        const origText = submitter.textContent;
        // Delay disabling by one tick so the browser serializes submitter name/value first.
        setTimeout(() => {
          submitter.disabled = true;
          if (loadingText) submitter.textContent = loadingText;
          const liveTarget = form.getAttribute("data-status-target");
          if (liveTarget) {
            const el = document.getElementById(liveTarget);
            if (el) el.textContent = loadingText || "Working…";
          }
        }, 0);
        setTimeout(() => {
          submitter.disabled = false;
          if (loadingText) submitter.textContent = origText;
        }, 30000);
      }
    });
  });

  const copyFeedback = document.querySelector("[data-copy-feedback]");
  document.querySelectorAll("[data-copy-text]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const text = btn.getAttribute("data-copy-text") || "";
      if (!text) return;
      const orig = btn.textContent;
      try {
        await navigator.clipboard.writeText(text);
        btn.textContent = "Copied";
        if (copyFeedback) copyFeedback.textContent = "API key copied to clipboard.";
        setTimeout(() => {
          btn.textContent = orig;
        }, 1600);
      } catch {
        btn.textContent = "Copy failed";
        if (copyFeedback) {
          copyFeedback.textContent = "Clipboard access denied. Select the key text and copy it manually.";
        }
        setTimeout(() => {
          btn.textContent = orig;
        }, 2500);
      }
    });
  });
});
