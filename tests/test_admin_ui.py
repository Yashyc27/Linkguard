import re

from fastapi.testclient import TestClient

from linkguard.app import create_app


def _extract_csrf(html: str) -> str:
    m = re.search(r'name="csrf_token"\s+value="([^"]+)"', html)
    assert m, "Missing csrf_token hidden input"
    return m.group(1)


def test_admin_ui_requires_login_and_enforces_csrf(make_settings) -> None:
    app = create_app(make_settings())
    client = TestClient(app)

    res = client.get("/admin", follow_redirects=False)
    assert res.status_code in (302, 303, 307)
    assert "/login" in res.headers["location"]

    bad_login = client.post(
        "/login",
        data={"username": "admin", "password": "wrong-password"},
        follow_redirects=False,
    )
    assert bad_login.status_code == 401
    assert "Invalid username or password" in bad_login.text

    ok_login = client.post(
        "/login",
        data={"username": "admin", "password": "admin-test-password"},
        follow_redirects=False,
    )
    assert ok_login.status_code == 303
    assert "lg_session" in client.cookies

    no_csrf = client.post(
        "/admin/lists",
        data={"rule_type": "allow", "match_type": "domain", "pattern": "acme.com", "note": "test"},
    )
    assert no_csrf.status_code == 403


def test_admin_ui_full_workflow_across_all_views(make_settings) -> None:
    app = create_app(make_settings())
    client = TestClient(app)

    client.post(
        "/login",
        data={"username": "admin", "password": "admin-test-password"},
        follow_redirects=False,
    )

    # 1. Verdict History + inline URL check
    verdicts_page = client.get("/admin")
    assert verdicts_page.status_code == 200
    csrf = _extract_csrf(verdicts_page.text)

    checked = client.post(
        "/admin/check",
        data={"url": "http://rnicrosoft-alert.xyz/login/verify", "csrf_token": csrf},
        follow_redirects=True,
    )
    assert checked.status_code == 200
    assert "rnicrosoft-alert.xyz" in checked.text
    assert "User / Client" in checked.text
    assert "admin" in checked.text

    # Also verify extension API key attribution appears in Verdict History
    api_chk = client.post(
        "/api/v1/check",
        headers={"X-API-Key": "lg_ext_test_secret"},
        json={"url": "https://paypa1-alert.xyz/signin", "source": "extension"},
    )
    assert api_chk.status_code == 200
    verdicts_after_ext = client.get("/admin")
    assert "Default Staff Extension Key" in verdicts_after_ext.text

    # 2. Top Flagged Domains
    domains_page = client.get("/admin/domains")
    assert domains_page.status_code == 200
    assert "rnicrosoft-alert.xyz" in domains_page.text

    # 3. Allow & Block Lists validation (preserves form_data on 422), add, and delete
    lists_page = client.get("/admin/lists")
    assert lists_page.status_code == 200
    csrf = _extract_csrf(lists_page.text)

    invalid_add = client.post(
        "/admin/lists",
        data={
            "rule_type": "block",
            "match_type": "domain",
            "pattern": "https://not-a-bare-domain.example/login",
            "note": "Keep this note",
            "csrf_token": csrf,
        },
        follow_redirects=False,
    )
    assert invalid_add.status_code == 422
    assert "https://not-a-bare-domain.example/login" in invalid_add.text
    assert "Keep this note" in invalid_add.text

    added = client.post(
        "/admin/lists",
        data={
            "rule_type": "block",
            "match_type": "domain",
            "pattern": "bad-login.top",
            "note": "Reported in email",
            "csrf_token": csrf,
        },
        follow_redirects=True,
    )
    assert added.status_code == 200
    assert "bad-login.top" in added.text

    rule_id = next(r["id"] for r in app.state.db.list_rules() if r["pattern"] == "bad-login.top")
    csrf = _extract_csrf(added.text)
    deleted = client.post(
        f"/admin/lists/{rule_id}/delete",
        data={"csrf_token": csrf},
        follow_redirects=True,
    )
    assert deleted.status_code == 200
    assert "Rule removed" in deleted.text

    # 4. Staff False-Positive Reports -> approve into allowlist
    rep_res = client.post(
        "/api/v1/reports",
        headers={"X-API-Key": "lg_ext_test_secret"},
        json={
            "url": "https://payroll-sso.acme-corp.example/login",
            "reported_verdict": "suspicious",
            "user_note": "Our real payroll portal",
        },
    )
    assert rep_res.status_code == 201
    report_id = rep_res.json()["report_id"]

    reports_page = client.get("/admin/reports")
    assert reports_page.status_code == 200
    assert "payroll-sso.acme-corp.example" in reports_page.text
    csrf = _extract_csrf(reports_page.text)

    resolved = client.post(
        f"/admin/reports/{report_id}/resolve",
        data={"action": "approve_allowlist", "note": "Verified with HR", "csrf_token": csrf},
        follow_redirects=True,
    )
    assert resolved.status_code == 200
    assert "Approved" in resolved.text or "allowlist" in resolved.text.lower()

    # 5. Model Metrics, Retrain Preview & Activation
    models_page = client.get("/admin/models")
    assert models_page.status_code == 200
    assert "v1.0.0" in models_page.text
    csrf = _extract_csrf(models_page.text)

    staged = client.post(
        "/admin/models/retrain",
        data={"version": "v1.1.0-ui", "feed_source": "", "csrf_token": csrf},
        follow_redirects=True,
    )
    assert staged.status_code == 200
    assert "v1.1.0-ui" in staged.text
    assert app.state.model_manager.active_version == "v1.0.0"

    csrf = _extract_csrf(staged.text)
    activated = client.post(
        "/admin/models/v1.1.0-ui/activate",
        data={"csrf_token": csrf},
        follow_redirects=True,
    )
    assert activated.status_code == 200
    assert app.state.model_manager.active_version == "v1.1.0-ui"

    # 6. API Keys create + revoke
    keys_page = client.get("/admin/keys")
    assert keys_page.status_code == 200
    csrf = _extract_csrf(keys_page.text)
    created_key = client.post(
        "/admin/keys",
        data={"name": "Finance Chrome", "role": "extension", "csrf_token": csrf},
        follow_redirects=True,
    )
    assert created_key.status_code == 200
    assert "lg_ext_" in created_key.text

    finance_key = next(k for k in app.state.db.list_api_keys() if k["name"] == "Finance Chrome")
    csrf = _extract_csrf(created_key.text)
    revoked = client.post(
        f"/admin/keys/{finance_key['id']}/revoke",
        data={"csrf_token": csrf},
        follow_redirects=True,
    )
    assert revoked.status_code == 200
    assert "revoked" in revoked.text.lower()

    # 7. Sign out revokes existing session cookie token immediately
    old_cookie = client.cookies.get("lg_session")
    assert old_cookie is not None
    csrf = _extract_csrf(revoked.text)
    logout_res = client.post("/logout", data={"csrf_token": csrf}, follow_redirects=False)
    assert logout_res.status_code == 303

    replay_client = TestClient(app)
    replay_client.cookies.set("lg_session", old_cookie)
    replayed = replay_client.get("/admin", follow_redirects=False)
    assert replayed.status_code == 303
    assert "/login" in replayed.headers["location"]
