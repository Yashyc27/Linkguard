"""End-to-end Playwright Chromium tests for Admin Console UI and MV3 Extension."""

from __future__ import annotations

from http.server import BaseHTTPRequestHandler, HTTPServer
import os
import socket
import threading
import time
from pathlib import Path

import uvicorn
from playwright.sync_api import sync_playwright

from linkguard.app import create_app
from linkguard.db import Database


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _screenshot_dir(tmp_path: Path) -> Path:
    custom = os.environ.get("LINKGUARD_TEST_SCREENSHOTS", "").strip()
    out = Path(custom) if custom else (tmp_path / "screenshots")
    out.mkdir(parents=True, exist_ok=True)
    return out


def _start_test_server(make_settings) -> tuple[str, str, uvicorn.Server, threading.Thread, Database]:
    port = _free_port()
    settings = make_settings(
        port=port,
        rate_limit=200,
        sandbox_rate_limit=20,
        admin_password="e2e-admin-password",
        extension_key="lg_ext_e2e_key_123",
        session_secret="e2e-session-secret",
    )
    app = create_app(settings)
    config = uvicorn.Config(app, host="127.0.0.1", port=port, log_level="warning")
    server = uvicorn.Server(config)
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    for _ in range(50):
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.2):
                break
        except OSError:
            time.sleep(0.1)
    return f"http://127.0.0.1:{port}", "lg_ext_e2e_key_123", server, thread, app.state.db


def test_admin_console_renders_desktop_and_mobile(make_settings, tmp_path: Path) -> None:
    base_url, _, server, thread, _ = _start_test_server(make_settings)
    screenshots_dir = _screenshot_dir(tmp_path)
    console_errors: list[str] = []

    try:
        with sync_playwright() as p:
            browser = p.chromium.launch(headless=True)
            context = browser.new_context(viewport={"width": 1280, "height": 800})
            page = context.new_page()
            page.on("pageerror", lambda err: console_errors.append(str(err)))

            page.goto(f"{base_url}/login", wait_until="networkidle")
            page.screenshot(path=str(screenshots_dir / "admin_login.png"))
            page.fill('input[name="username"]', "admin")
            page.fill('input[name="password"]', "e2e-admin-password")
            page.click('button[type="submit"]')
            page.wait_for_url(f"{base_url}/admin**")

            page.fill("#check-url", "http://rnicrosoft-security-alert.xyz/login/verify")
            page.click('form[action="/admin/check"] button[type="submit"]')
            page.wait_for_load_state("networkidle")
            assert "rnicrosoft-security-alert.xyz" in page.content()
            page.screenshot(path=str(screenshots_dir / "admin_verdicts_desktop.png"))

            for route in ("/admin/domains", "/admin/lists", "/admin/reports", "/admin/models", "/admin/keys"):
                page.goto(f"{base_url}{route}", wait_until="networkidle")
                overflow = page.evaluate(
                    "() => document.documentElement.scrollWidth > window.innerWidth + 2"
                )
                assert overflow is False, f"Desktop overflow on {route}"
            page.screenshot(path=str(screenshots_dir / "admin_models_desktop.png"))

            page.set_viewport_size({"width": 375, "height": 812})
            for route in ("/admin", "/admin/models"):
                page.goto(f"{base_url}{route}", wait_until="networkidle")
                overflow = page.evaluate(
                    "() => document.documentElement.scrollWidth > window.innerWidth + 2"
                )
                assert overflow is False, f"Mobile overflow on {route}"
            page.screenshot(path=str(screenshots_dir / "admin_models_mobile.png"))

            assert console_errors == []
            context.close()
            browser.close()
    finally:
        server.should_exit = True
        thread.join(timeout=5)


def test_extension_loads_and_blocks_clicked_phishing_link(make_settings, tmp_path: Path) -> None:
    base_url, ext_key, server, thread, db = _start_test_server(make_settings)
    ext_path = Path(__file__).resolve().parent.parent / "extension"
    user_data_dir = tmp_path / "chrome_profile"
    screenshots_dir = _screenshot_dir(tmp_path)

    mail_port = _free_port()

    class _MailHandler(BaseHTTPRequestHandler):
        def do_GET(self):  # noqa: N802
            body = (
                b"<html><body style='font-family:sans-serif;padding:24px'>"
                b"<h2>Staff Webmail Inbox</h2>"
                b"<p>Please review the attached login link:</p>"
                b"<a id='phish-link' href='http://paypa1-resolution-center.xyz/login/verify'>"
                b"Verify PayPal Business Account</a>"
                b"<br><a id='allow-link' href='http://approved-vendor-login.xyz/sso'>"
                b"Approved Vendor SSO</a>"
                b"</body></html>"
            )
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, format, *args):
            return

    mail_server = HTTPServer(("127.0.0.1", mail_port), _MailHandler)
    mail_thread = threading.Thread(target=mail_server.serve_forever, daemon=True)
    mail_thread.start()

    console_errors: list[str] = []
    try:
        with sync_playwright() as p:
            context = p.chromium.launch_persistent_context(
                str(user_data_dir),
                channel="chromium",
                headless=True,
                args=[
                    f"--disable-extensions-except={ext_path}",
                    f"--load-extension={ext_path}",
                ],
                viewport={"width": 1280, "height": 800},
            )
            page = context.pages[0] if context.pages else context.new_page()
            page.on("pageerror", lambda err: console_errors.append(str(err)))

            service_workers = context.service_workers
            if not service_workers:
                sw = context.wait_for_event("serviceworker", timeout=10_000)
            else:
                sw = service_workers[0]
            ext_id = sw.url.split("/")[2]

            page.goto(f"chrome-extension://{ext_id}/options.html", wait_until="domcontentloaded")
            page.fill("#serverUrl", base_url)
            page.fill("#apiKey", ext_key)
            page.click('button[type="submit"]')
            page.wait_for_selector("#status.ok")

            mail_page = context.new_page()
            mail_page.goto(f"http://127.0.0.1:{mail_port}/", wait_until="domcontentloaded")
            mail_page.click("#phish-link")
            mail_page.wait_for_url(f"chrome-extension://{ext_id}/warning.html**", timeout=10_000)
            mail_page.wait_for_selector("#reasons-list li")
            reasons_count = mail_page.locator("#reasons-list li").count()
            assert reasons_count >= 2, f"Expected >=2 plain-English reasons, got {reasons_count}"
            warning_text = mail_page.inner_text("body")
            assert "paypa1-resolution-center.xyz" in warning_text
            assert "Hold on" in warning_text or "Caution" in warning_text
            mail_page.screenshot(path=str(screenshots_dir / "extension_warning.png"))

            mail_page.click("#btn-toggle-report")
            mail_page.fill("#report-note", "Verified internal test link")
            mail_page.click('#report-form button[type="submit"]')
            mail_page.wait_for_function(
                "() => document.getElementById('report-feedback').textContent.includes('Reported')"
            )

            reports = db.list_reports(status="open")
            assert any("paypa1-resolution-center.xyz" in r["domain"] for r in reports)

            # Allowlisted phishing-looking domain must open directly without showing warning.html
            db.add_rule("allow", "domain", "approved-vendor-login.xyz", "IT approved portal", "admin")
            context.route(
                "http://approved-vendor-login.xyz/**",
                lambda route: route.fulfill(
                    status=200,
                    content_type="text/html",
                    body="<html><body><h1>Approved Vendor SSO</h1></body></html>",
                ),
            )
            mail_page.goto(f"http://127.0.0.1:{mail_port}/", wait_until="domcontentloaded")
            mail_page.click("#allow-link")
            mail_page.wait_for_url("http://approved-vendor-login.xyz/**", timeout=10_000)
            assert "warning.html" not in mail_page.url
            assert "Approved Vendor SSO" in mail_page.inner_text("body")

            assert console_errors == []
            context.close()
    finally:
        mail_server.shutdown()
        mail_thread.join(timeout=3)
        server.should_exit = True
        thread.join(timeout=5)
