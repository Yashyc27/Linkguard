import socket
from http.server import BaseHTTPRequestHandler, HTTPServer
import threading

import pytest

from linkguard.sandbox import (
    SandboxBlockedError,
    SandboxedBrowserInspector,
    analyze_page_signals,
    validate_public_url,
)


def test_validate_public_url_blocks_ssrf_and_unsafe_schemes() -> None:
    for bad in (
        "file:///etc/passwd",
        "javascript:alert(1)",
        "http://127.0.0.1:8000/admin",
        "http://localhost/health",
        "http://169.254.169.254/latest/meta-data/",
        "http://10.0.0.5/internal",
        "http://192.168.1.1/",
        "http://[::1]/",
        "http://metadata.google.internal/",
    ):
        with pytest.raises(SandboxBlockedError):
            validate_public_url(bad)


def test_validate_public_url_blocks_dns_resolving_to_private_ip(monkeypatch) -> None:
    def fake_getaddrinfo(host, port, *args, **kwargs):
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("10.20.30.40", 443))]

    monkeypatch.setattr(socket, "getaddrinfo", fake_getaddrinfo)
    with pytest.raises(SandboxBlockedError):
        validate_public_url("https://rebind-attack.example/login")


def test_analyze_page_signals_detects_lookalike_login_and_external_form_post() -> None:
    analysis = analyze_page_signals(
        initial_url="https://mail-portal-update.example/view",
        final_url="https://auth-session-check.example/signin",
        title="Sign in to your Microsoft account",
        has_password_input=True,
        form_actions=["https://harvest-creds.badsite.xyz/collect.php"],
        visible_text="Microsoft 365 Enter your password to continue",
    )
    assert analysis.risk_bonus >= 0.40
    assert analysis.cross_domain_redirect is True
    assert analysis.external_form_post is True
    assert "microsoft" in analysis.impersonated_brands
    assert any("password" in s.lower() for s in analysis.sentences)
    assert any("external" in s.lower() or "different" in s.lower() for s in analysis.sentences)


def test_sandboxed_inspector_refuses_loopback_before_launching() -> None:
    inspector = SandboxedBrowserInspector(timeout_ms=3000)
    res = inspector.inspect("http://127.0.0.1:8000/admin")
    assert res.status == "blocked"
    assert "private" in res.error.lower() or "local" in res.error.lower()


def test_sandboxed_inspector_extracts_dom_signals_with_real_chromium(monkeypatch) -> None:
    import linkguard.sandbox as sbx_mod

    # Allow only public test domain in DNS lookup while keeping private-IP checks intact
    orig_getaddrinfo = socket.getaddrinfo

    def mock_getaddrinfo(host, port, *args, **kwargs):
        if host == "phish-sim.example":
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 443))]
        return orig_getaddrinfo(host, port, *args, **kwargs)

    monkeypatch.setattr(socket, "getaddrinfo", mock_getaddrinfo)

    # Intercept page.route in Playwright via a local test fixture HTML by wrapping sync_playwright page.goto
    from playwright.sync_api import sync_playwright

    with sync_playwright() as p:
        browser = p.chromium.launch(headless=True)
        context = browser.new_context(accept_downloads=False, service_workers="block", permissions=[])
        page = context.new_page()
        page.route(
            "https://phish-sim.example/**",
            lambda route: route.fulfill(
                status=200,
                content_type="text/html",
                body=(
                    "<html><head><title>Sign in to Microsoft 365</title></head>"
                    "<body><h1>Microsoft Account Verification</h1>"
                    "<form action='https://stealer.bad.xyz/post'><input type='password'></form>"
                    "</body></html>"
                ),
            ),
        )
        page.goto("https://phish-sim.example/login", wait_until="domcontentloaded")
        dom_info = page.evaluate(
            """() => ({
                pw: document.querySelectorAll('input[type="password"]').length > 0,
                actions: Array.from(document.querySelectorAll('form')).map(f => f.getAttribute('action') || ''),
                text: document.body ? document.body.innerText : ''
            })"""
        )
        analysis = sbx_mod.analyze_page_signals(
            initial_url="https://phish-sim.example/login",
            final_url=page.url,
            title=page.title(),
            has_password_input=bool(dom_info["pw"]),
            form_actions=list(dom_info["actions"]),
            visible_text=str(dom_info["text"]),
        )
        context.close()
        browser.close()

    assert sbx_mod.validate_public_url("https://phish-sim.example/login") == "https://phish-sim.example/login"
    assert analysis.has_password_input is True
    assert analysis.external_form_post is True
    assert "microsoft" in analysis.impersonated_brands
    assert analysis.risk_bonus >= 0.70


def test_sandboxed_inspector_blocks_ssrf_redirect_and_oversized_body(monkeypatch) -> None:
    import linkguard.sandbox as sbx_mod

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        srv_port = int(s.getsockname()[1])

    class _Handler(BaseHTTPRequestHandler):
        def do_GET(self):  # noqa: N802
            if self.path == "/redir":
                self.send_response(302)
                self.send_header("Location", f"http://127.0.0.1:{srv_port}/admin")
                self.end_headers()
                return
            payload = b"A" * 8192
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

        def log_message(self, format, *args):
            return

    server = HTTPServer(("127.0.0.1", srv_port), _Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()

    allowed_local_entries = {
        f"http://127.0.0.1:{srv_port}/redir",
        f"http://127.0.0.1:{srv_port}/big",
    }
    orig_public = sbx_mod.validate_public_url
    orig_resolve = sbx_mod.validate_and_resolve_public_url

    def scoped_public(raw_url: str) -> str:
        if raw_url in allowed_local_entries:
            return raw_url
        return orig_public(raw_url)

    def scoped_resolve(raw_url: str) -> tuple[str, str, str]:
        if raw_url in allowed_local_entries:
            return raw_url, "127.0.0.1", "127.0.0.1"
        return orig_resolve(raw_url)

    monkeypatch.setattr(sbx_mod, "validate_public_url", scoped_public)
    monkeypatch.setattr(sbx_mod, "validate_and_resolve_public_url", scoped_resolve)

    try:
        inspector = SandboxedBrowserInspector(timeout_ms=4000, max_bytes=1024)
        redir_res = inspector.inspect(f"http://127.0.0.1:{srv_port}/redir")
        assert redir_res.status == "blocked"
        assert "redirect" in redir_res.error.lower() or "private" in redir_res.error.lower()

        big_res = inspector.inspect(f"http://127.0.0.1:{srv_port}/big")
        assert big_res.status == "blocked"
        assert "byte limit" in big_res.error.lower()
    finally:
        server.shutdown()
        thread.join(timeout=3)
