(() => {
  const inFlightUrls = new Set();

  function isExternalNavigableAnchor(anchor) {
    if (!anchor || !anchor.href) return false;
    if (anchor.hasAttribute("download")) return false;
    const rawHref = anchor.getAttribute("href") || "";
    if (!rawHref || rawHref.startsWith("#")) return false;
    try {
      const url = new URL(anchor.href);
      if (url.protocol !== "http:" && url.protocol !== "https:") return false;
      if (url.href.split("#")[0] === window.location.href.split("#")[0] && url.hash) {
        return false;
      }
      return true;
    } catch {
      return false;
    }
  }

  function handleLinkActivation(event, isMiddleClick) {
    if (event.defaultPrevented) return;
    if (!isMiddleClick && event.button !== 0) return;
    if (isMiddleClick && event.button !== 1) return;

    const target = event.target instanceof Element ? event.target : null;
    const anchor = target ? target.closest("a[href]") : null;
    if (!isExternalNavigableAnchor(anchor)) return;

    const url = anchor.href;
    event.preventDefault();
    if (inFlightUrls.has(url)) return;
    inFlightUrls.add(url);

    const openNewTab =
      isMiddleClick ||
      event.ctrlKey ||
      event.metaKey ||
      event.shiftKey ||
      anchor.target === "_blank";

    const prevCursor = document.documentElement.style.cursor;
    document.documentElement.style.cursor = "progress";

    chrome.runtime.sendMessage(
      {
        type: "CHECK_LINK",
        url,
        fromClick: true,
        navigateOnWarn: true,
        navigateOnAllow: openNewTab,
        openNewTab,
      },
      (response) => {
        inFlightUrls.delete(url);
        document.documentElement.style.cursor = prevCursor;

        if (chrome.runtime.lastError || !response) {
          if (!openNewTab) {
            window.location.assign(url);
          } else {
            window.open(url, "_blank", "noopener");
          }
          return;
        }

        if (response.action === "warn") {
          return;
        }

        if (!openNewTab) {
          window.location.assign(url);
        }
      }
    );
  }

  document.addEventListener("click", (e) => handleLinkActivation(e, false), true);
  document.addEventListener("auxclick", (e) => handleLinkActivation(e, true), true);
})();
