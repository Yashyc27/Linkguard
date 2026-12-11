from pathlib import Path

from fastapi.testclient import TestClient

from linkguard.app import create_app
from linkguard.cli import main as cli_main
from linkguard.db import Database


def test_api_auth_boundaries_and_validation(make_settings) -> None:
    app = create_app(make_settings())
    client = TestClient(app)

    assert client.get("/health").status_code == 200
    assert client.post("/api/v1/check", json={"url": "https://google.com"}).status_code == 401
    assert (
        client.post(
            "/api/v1/check",
            headers={"X-API-Key": "wrong-key"},
            json={"url": "https://google.com"},
        ).status_code
        == 401
    )

    ext_headers = {"X-API-Key": "lg_ext_test_secret"}
    assert client.get("/api/v1/admin/lists", headers=ext_headers).status_code == 403

    bad = client.post("/api/v1/check", headers=ext_headers, json={"url": "not-a-valid-host"})
    assert bad.status_code == 422


def test_api_check_caching_and_instant_allow_block_overrides(make_settings) -> None:
    app = create_app(make_settings())
    client = TestClient(app)
    ext_headers = {"X-API-Key": "lg_ext_test_secret"}

    admin_key, _ = app.state.db.create_api_key("CI Admin", role="admin")
    adm_headers = {"X-API-Key": admin_key}

    target = "http://rnicrosoft-login-alert.xyz/verify"
    first = client.post("/api/v1/check", headers=ext_headers, json={"url": target})
    assert first.status_code == 200
    data1 = first.json()
    assert data1["verdict"] in ("phishing", "suspicious")
    assert data1["verdict_source"] == "model"
    assert data1["cached"] is False
    assert len(data1["reasons"]) >= 1

    second = client.post("/api/v1/check", headers=ext_headers, json={"url": target})
    assert second.status_code == 200
    assert second.json()["cached"] is True

    add_allow = client.post(
        "/api/v1/admin/lists",
        headers=adm_headers,
        json={"rule_type": "allow", "match_type": "domain", "pattern": "rnicrosoft-login-alert.xyz", "note": "Approved pen-test"},
    )
    assert add_allow.status_code == 201

    after_allow = client.post("/api/v1/check", headers=ext_headers, json={"url": target})
    assert after_allow.status_code == 200
    assert after_allow.json()["verdict"] == "safe"
    assert after_allow.json()["verdict_source"] == "allowlist"
    assert after_allow.json()["cached"] is False

    add_block = client.post(
        "/api/v1/admin/lists",
        headers=adm_headers,
        json={"rule_type": "block", "match_type": "domain", "pattern": "evil-blocked.example", "note": "Known threat"},
    )
    assert add_block.status_code == 201
    blocked = client.post(
        "/api/v1/check",
        headers=ext_headers,
        json={"url": "https://evil-blocked.example/login"},
    )
    assert blocked.status_code == 200
    assert blocked.json()["verdict"] == "phishing"
    assert blocked.json()["verdict_source"] == "blocklist"


def test_api_rate_limiting_and_false_positive_reports(make_settings) -> None:
    app = create_app(make_settings(rate_limit=2))
    client = TestClient(app)
    ext_headers = {"X-API-Key": "lg_ext_test_secret"}

    r1 = client.post("/api/v1/check", headers=ext_headers, json={"url": "https://google.com"})
    r2 = client.post("/api/v1/check", headers=ext_headers, json={"url": "https://github.com"})
    r3 = client.post("/api/v1/check", headers=ext_headers, json={"url": "https://python.org"})
    assert r1.status_code == 200
    assert r2.status_code == 200
    assert r3.status_code == 429
    assert "Retry-After" in r3.headers

    rep = client.post(
        "/api/v1/reports",
        headers=ext_headers,
        json={
            "verdict_id": r1.json()["verdict_id"],
            "url": "https://google.com/",
            "reported_verdict": r1.json()["verdict"],
            "user_note": "Test report",
        },
    )
    assert rep.status_code == 201
    assert rep.json()["status"] == "open"


def test_api_cookie_csrf_sandbox_limit_and_validation(make_settings) -> None:
    app = create_app(make_settings(rate_limit=50, sandbox_rate_limit=1))
    client = TestClient(app)
    ext_headers = {"X-API-Key": "lg_ext_test_secret"}

    # Sandbox rate limit applies independently on uncached inspect_page=true checks
    s1 = client.post(
        "/api/v1/check",
        headers=ext_headers,
        json={"url": "http://127.0.0.1/first", "inspect_page": True},
    )
    assert s1.status_code == 200
    s2 = client.post(
        "/api/v1/check",
        headers=ext_headers,
        json={"url": "http://127.0.0.1/second", "inspect_page": True},
    )
    assert s2.status_code == 429
    assert "Retry-After" in s2.headers

    # Cookie-auth calls against /api/v1/admin/* require X-CSRF-Token
    login = client.post(
        "/login",
        data={"username": "admin", "password": "admin-test-password"},
        follow_redirects=False,
    )
    assert login.status_code == 303
    no_csrf = client.post(
        "/api/v1/admin/lists",
        json={"rule_type": "allow", "match_type": "domain", "pattern": "acme.com"},
    )
    assert no_csrf.status_code == 403

    admin_key, _ = app.state.db.create_api_key("Validation Admin", role="admin")
    adm_headers = {"X-API-Key": admin_key}
    bad_domain = client.post(
        "/api/v1/admin/lists",
        headers=adm_headers,
        json={"rule_type": "allow", "match_type": "domain", "pattern": "https://acme.com/path"},
    )
    assert bad_domain.status_code == 422

    bad_ver = client.post(
        "/api/v1/admin/models/retrain",
        headers=adm_headers,
        json={"version": "../evil"},
    )
    assert bad_ver.status_code == 422


def test_cli_retrain_stages_candidate_without_activating(make_settings, tmp_path: Path, capsys) -> None:
    settings = make_settings()
    feed = tmp_path / "feed.txt"
    feed.write_text("https://okta-verify-alert.xyz/sso\n", encoding="utf-8")

    rc = cli_main(
        [
            "--base-dir",
            str(tmp_path),
            "retrain",
            "--feed",
            str(feed),
            "--stage-only",
            "--version",
            "v1.1.0-cand",
        ]
    )
    assert rc == 0
    out = capsys.readouterr().out
    assert "v1.0.0" in out
    assert "v1.1.0-cand" in out

    db = Database(settings.db_path)
    active = db.get_active_model_record()
    assert active is not None
    assert active["version"] == "v1.0.0"
    staged = db.get_model_version("v1.1.0-cand")
    assert staged is not None
    assert staged["status"] == "staged"
