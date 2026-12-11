"""SSRF-hardened, ephemeral headless Chromium inspector for optional safe page inspection."""

from __future__ import annotations

import ipaddress
import re
import socket
import threading
from dataclasses import asdict, dataclass
from typing import Any
from urllib.parse import urljoin, urlsplit

from linkguard.explain import brand_display_name
from linkguard.features import (
    BRAND_OFFICIAL_DOMAINS,
    canonicalize_url,
    extract_domain_parts,
)

_BLOCKED_HOST_SUFFIXES = (".local", ".internal", ".localhost", ".arpa", ".home.arpa")
_SANDBOX_SEMAPHORE = threading.Semaphore(2)


class SandboxBlockedError(ValueError):
    """Raised when a URL fails SSRF, scheme, or private-network validation."""


def _is_forbidden_ip(ip_str: str) -> bool:
    try:
        ip = ipaddress.ip_address(ip_str.strip("[]"))
    except ValueError:
        return True
    return (
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
        or not ip.is_global
    )


def validate_and_resolve_public_url(raw_url: str) -> tuple[str, str, str]:
    """Validate scheme and DNS, returning (canonical_url, hostname, primary_public_ip)."""
    try:
        canon = canonicalize_url(raw_url)
    except ValueError as exc:
        raise SandboxBlockedError(str(exc)) from exc

    parts = urlsplit(canon)
    hostname = (parts.hostname or "").lower().rstrip(".")
    if not hostname:
        raise SandboxBlockedError("Missing hostname")

    if hostname == "localhost" or any(hostname.endswith(sfx) for sfx in _BLOCKED_HOST_SUFFIXES):
        raise SandboxBlockedError(f"Blocked local or internal host: {hostname}")

    try:
        ipaddress.ip_address(hostname.strip("[]"))
        is_literal_ip = True
    except ValueError:
        is_literal_ip = False

    if is_literal_ip:
        clean_ip = hostname.strip("[]")
        if _is_forbidden_ip(clean_ip):
            raise SandboxBlockedError(f"Blocked private or reserved IP address: {hostname}")
        return canon, hostname, clean_ip

    port = parts.port or (443 if parts.scheme == "https" else 80)
    try:
        addr_infos = socket.getaddrinfo(hostname, port, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise SandboxBlockedError(f"DNS lookup failed for {hostname}: {exc}") from exc

    if not addr_infos:
        raise SandboxBlockedError(f"No DNS records found for {hostname}")

    resolved_ips: list[str] = []
    for info in addr_infos:
        resolved_ip = info[4][0]
        if _is_forbidden_ip(resolved_ip):
            raise SandboxBlockedError(
                f"Blocked private or local resolved IP ({resolved_ip}) for {hostname}"
            )
        resolved_ips.append(resolved_ip)
    return canon, hostname, resolved_ips[0]


def validate_public_url(raw_url: str) -> str:
    """Validate URL scheme and verify hostname does not resolve to local or private networks."""
    canon, _, _ = validate_and_resolve_public_url(raw_url)
    return canon


def _registered_domain(url: str) -> str:
    host = (urlsplit(url).hostname or "").lower()
    reg, _, _, _ = extract_domain_parts(host)
    return reg


@dataclass
class SandboxAnalysis:
    cross_domain_redirect: bool
    has_password_input: bool
    external_form_post: bool
    impersonated_brands: list[str]
    risk_bonus: float
    sentences: list[str]


def analyze_page_signals(
    *,
    initial_url: str,
    final_url: str,
    title: str,
    has_password_input: bool,
    form_actions: list[str],
    visible_text: str,
) -> SandboxAnalysis:
    """Evaluate rendered DOM signals for credential-harvesting and brand impersonation."""
    init_reg = _registered_domain(initial_url)
    final_reg = _registered_domain(final_url)
    cross_domain_redirect = bool(init_reg and final_reg and init_reg != final_reg)

    text_blob = f"{title} {visible_text[:2500]}".lower()
    impersonated: list[str] = []
    for brand, official_domains in BRAND_OFFICIAL_DOMAINS.items():
        if final_reg in official_domains:
            continue
        if len(brand) <= 3:
            continue
        if re.search(rf"\b{re.escape(brand)}\b", text_blob):
            impersonated.append(brand)

    external_domains: list[str] = []
    for raw_action in form_actions:
        act = (raw_action or "").strip()
        if not act or act.startswith("#") or act.lower().startswith("javascript:"):
            continue
        resolved = urljoin(final_url, act)
        act_parts = urlsplit(resolved)
        if act_parts.scheme in ("http", "https"):
            act_reg = _registered_domain(resolved)
            if act_reg and final_reg and act_reg != final_reg:
                external_domains.append(act_reg)

    external_form_post = len(external_domains) > 0
    risk_bonus = 0.0
    sentences: list[str] = []

    if has_password_input and impersonated:
        risk_bonus += 0.45
        brand_label = brand_display_name(impersonated[0])
        sentences.append(
            f"The fetched page displays a password login form referencing '{brand_label}', even though it is hosted on '{final_reg}'."
        )
    elif has_password_input and cross_domain_redirect:
        risk_bonus += 0.25
        sentences.append(
            f"The link redirected to a different site ('{final_reg}') that asks for a password."
        )
    elif impersonated:
        risk_bonus += 0.18
        sentences.append(
            f"The page text references '{brand_display_name(impersonated[0])}' while hosted on '{final_reg}'."
        )

    if external_form_post:
        risk_bonus += 0.35
        sentences.append(
            f"A form on this page submits entered data to an external domain ('{external_domains[0]}')."
        )

    if cross_domain_redirect and not (has_password_input and not impersonated):
        risk_bonus += 0.10
        sentences.append(
            f"Opening this link redirected away from '{init_reg}' to '{final_reg}'."
        )

    return SandboxAnalysis(
        cross_domain_redirect=cross_domain_redirect,
        has_password_input=has_password_input,
        external_form_post=external_form_post,
        impersonated_brands=impersonated,
        risk_bonus=round(min(0.75, risk_bonus), 4),
        sentences=sentences,
    )


@dataclass
class SandboxInspectionResult:
    status: str  # "completed" | "blocked" | "error"
    final_url: str | None = None
    title: str = ""
    has_password_input: bool = False
    external_form_post: bool = False
    cross_domain_redirect: bool = False
    impersonated_brands: list[str] | None = None
    risk_bonus: float = 0.0
    sentences: list[str] | None = None
    error: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


class SandboxedBrowserInspector:
    """Runs one-off page inspection inside an isolated, SSRF-guarded Chromium context."""

    def __init__(
        self,
        *,
        timeout_ms: int = 6000,
        max_bytes: int = 2_097_152,
        no_sandbox: bool = False,
    ) -> None:
        self.timeout_ms = timeout_ms
        self.max_bytes = max_bytes
        self.no_sandbox = no_sandbox

    def inspect(self, raw_url: str) -> SandboxInspectionResult:
        try:
            target_url, pinned_host, pinned_ip = validate_and_resolve_public_url(raw_url)
        except SandboxBlockedError as exc:
            return SandboxInspectionResult(status="blocked", error=str(exc))

        if not _SANDBOX_SEMAPHORE.acquire(timeout=2.0):
            return SandboxInspectionResult(
                status="error",
                error="Sandbox inspector is busy. Try again in a few seconds.",
            )

        try:
            return self._run_browser(target_url, pinned_host, pinned_ip)
        finally:
            _SANDBOX_SEMAPHORE.release()

    def _run_browser(
        self, target_url: str, pinned_host: str, pinned_ip: str
    ) -> SandboxInspectionResult:
        from playwright.sync_api import sync_playwright

        launch_args = [
            "--disable-extensions",
            "--disable-background-networking",
            "--disable-sync",
            "--disable-translate",
            "--no-first-run",
            "--mute-audio",
            f"--host-resolver-rules=MAP {pinned_host} {pinned_ip}",
        ]
        if self.no_sandbox:
            launch_args.append("--no-sandbox")

        redirect_hops = 0
        blocked_reason: str | None = None
        fetch_error: str | None = None
        try:
            with sync_playwright() as p:
                browser = p.chromium.launch(headless=True, args=launch_args)
                try:
                    context = browser.new_context(
                        accept_downloads=False,
                        ignore_https_errors=False,
                        service_workers="block",
                        permissions=[],
                        java_script_enabled=True,
                        viewport={"width": 1280, "height": 800},
                    )
                    try:
                        page = context.new_page()
                        page.set_default_timeout(self.timeout_ms)

                        def route_guard(route: Any) -> None:
                            nonlocal redirect_hops, blocked_reason, fetch_error
                            req = route.request
                            if req.resource_type in ("media", "font"):
                                route.abort()
                                return
                            try:
                                validate_public_url(req.url)
                            except SandboxBlockedError as exc:
                                if req.is_navigation_request():
                                    blocked_reason = str(exc)
                                route.abort()
                                return

                            if req.is_navigation_request() and req.frame == page.main_frame:
                                try:
                                    resp = route.fetch(max_redirects=0, timeout=self.timeout_ms)
                                except Exception as exc:
                                    fetch_error = f"Navigation fetch failed: {exc}"
                                    route.abort()
                                    return
                                headers_lower = {k.lower(): v for k, v in resp.headers.items()}
                                if 300 <= resp.status < 400 and "location" in headers_lower:
                                    redirect_hops += 1
                                    if redirect_hops > 5:
                                        blocked_reason = "Exceeded maximum safe redirect limit (5)"
                                        route.abort()
                                        return
                                    next_url = urljoin(req.url, headers_lower["location"])
                                    try:
                                        validate_public_url(next_url)
                                    except SandboxBlockedError as exc:
                                        blocked_reason = f"Blocked unsafe redirect: {exc}"
                                        route.abort()
                                        return
                                    route.fulfill(response=resp)
                                    return

                                body = resp.body()
                                if len(body) > self.max_bytes:
                                    blocked_reason = "Page exceeded maximum safe inspection byte limit"
                                    route.abort()
                                    return
                                route.fulfill(response=resp, body=body)
                                return

                            route.continue_()

                        page.route("**/*", route_guard)
                        page.goto(
                            target_url,
                            wait_until="domcontentloaded",
                            timeout=self.timeout_ms,
                        )
                        if blocked_reason:
                            return SandboxInspectionResult(status="blocked", error=blocked_reason)
                        if fetch_error:
                            return SandboxInspectionResult(status="error", error=fetch_error)
                        page.wait_for_timeout(400)
                        final_url = page.url or target_url
                        title = page.title() or ""
                        dom_info = page.evaluate(
                            """() => {
                                const pw = document.querySelectorAll('input[type="password"]').length > 0;
                                const actions = Array.from(document.querySelectorAll('form'))
                                    .map(f => f.getAttribute('action') || '');
                                const text = (document.body && document.body.innerText)
                                    ? document.body.innerText.slice(0, 3000) : '';
                                return { pw, actions, text };
                            }"""
                        )
                        analysis = analyze_page_signals(
                            initial_url=target_url,
                            final_url=final_url,
                            title=title,
                            has_password_input=bool(dom_info["pw"]),
                            form_actions=list(dom_info["actions"]),
                            visible_text=str(dom_info["text"]),
                        )
                        return SandboxInspectionResult(
                            status="completed",
                            final_url=final_url,
                            title=title,
                            has_password_input=analysis.has_password_input,
                            external_form_post=analysis.external_form_post,
                            cross_domain_redirect=analysis.cross_domain_redirect,
                            impersonated_brands=analysis.impersonated_brands,
                            risk_bonus=analysis.risk_bonus,
                            sentences=analysis.sentences,
                        )
                    finally:
                        context.close()
                finally:
                    browser.close()
        except Exception as exc:
            if blocked_reason:
                return SandboxInspectionResult(status="blocked", error=blocked_reason)
            if fetch_error:
                return SandboxInspectionResult(status="error", error=fetch_error)
            return SandboxInspectionResult(status="error", error=f"Sandbox inspection failed: {exc}")
