import time
from pathlib import Path

from linkguard.db import Database
from linkguard.security import (
    SessionSigner,
    SlidingWindowRateLimiter,
    TTLCache,
    hash_password,
    verify_password,
)


def test_db_bootstrap_credentials_and_auth(tmp_path: Path) -> None:
    db = Database(tmp_path / "linkguard.db")
    db.init_schema()
    creds = db.ensure_bootstrap_credentials(
        admin_user="admin",
        admin_password="secret-password-123",
        extension_key="lg_ext_test_key_1",
    )
    assert creds["admin_created"] is True
    assert creds["extension_key_created"] is True

    # Calling again must not overwrite existing user/key
    second = db.ensure_bootstrap_credentials(
        admin_user="admin",
        admin_password="different-password",
        extension_key="lg_ext_other",
    )
    assert second["admin_created"] is False
    assert db.authenticate_admin("admin", "secret-password-123") is True
    assert db.authenticate_admin("admin", "wrong") is False

    ext_info = db.verify_api_key("lg_ext_test_key_1")
    assert ext_info is not None
    assert ext_info["role"] == "extension"
    assert db.verify_api_key("lg_ext_invalid") is None


def test_db_allow_block_rule_matching_and_list_version(tmp_path: Path) -> None:
    db = Database(tmp_path / "linkguard.db")
    db.init_schema()
    v0 = db.get_list_version()

    db.add_rule("allow", "domain", "acme.com", "Corporate root domain", "admin")
    v1 = db.get_list_version()
    assert v1 > v0

    # Domain rule matches exact domain and subdomains, not unrelated suffix
    hit = db.match_rule("https://portal.acme.com/login", "https://portal.acme.com/login", "portal.acme.com")
    assert hit is not None
    assert hit["rule_type"] == "allow"

    miss = db.match_rule("https://evil-acme.com/login", "https://evil-acme.com/login", "evil-acme.com")
    assert miss is None

    # Exact URL block overrides broader domain allow
    db.add_rule("block", "url", "https://portal.acme.com/compromised", "Phishing upload", "admin")
    exact_hit = db.match_rule(
        "https://portal.acme.com/compromised",
        "https://portal.acme.com/compromised",
        "portal.acme.com",
    )
    assert exact_hit is not None
    assert exact_hit["rule_type"] == "block"


def test_db_verdicts_reports_and_models(tmp_path: Path) -> None:
    db = Database(tmp_path / "linkguard.db")
    db.init_schema()

    tables = db.list_tables()
    for required in ("urls", "verdicts", "lists", "reports", "model_versions"):
        assert required in tables

    vid = db.record_verdict(
        url="http://rnicrosoft-login.xyz/auth",
        canonical_url="http://rnicrosoft-login.xyz/auth",
        domain="rnicrosoft-login.xyz",
        registered_domain="rnicrosoft-login.xyz",
        verdict="phishing",
        score=0.94,
        verdict_source="model",
        model_version="v1.0.0",
        reasons=[{"feature": "brand_lookalike_score", "sentence": "Mimics Microsoft."}],
        sandbox=None,
        client_source="extension",
        api_key_id=None,
    )
    assert vid
    top = db.top_flagged_domains(limit=5)
    assert len(top) == 1
    assert top[0]["domain"] == "rnicrosoft-login.xyz"
    assert top[0]["flagged_count"] == 1

    rid = db.create_report(
        verdict_id=vid,
        url="http://rnicrosoft-login.xyz/auth",
        domain="rnicrosoft-login.xyz",
        reported_verdict="phishing",
        user_note="Actually test link",
    )
    open_reports = db.list_reports(status="open")
    assert len(open_reports) == 1
    assert open_reports[0]["id"] == rid


def test_password_hashing_session_signer_rate_limiter_and_cache() -> None:
    pw_hash = hash_password("hunter2-strong")
    assert verify_password("hunter2-strong", pw_hash) is True
    assert verify_password("wrong", pw_hash) is False

    signer = SessionSigner("super-secret-key-for-tests")
    token = signer.sign("admin", ttl_seconds=60)
    assert signer.verify(token) == "admin"
    assert signer.verify(token + "tamper") is None

    limiter = SlidingWindowRateLimiter(limit=2, window_seconds=60)
    assert limiter.check("k1").allowed is True
    assert limiter.check("k1").allowed is True
    blocked = limiter.check("k1")
    assert blocked.allowed is False
    assert blocked.retry_after >= 1

    cache = TTLCache(max_size=2, ttl_seconds=0.1)
    cache.set(("a", 1), {"verdict": "safe"})
    assert cache.get(("a", 1)) == {"verdict": "safe"}
    time.sleep(0.15)
    assert cache.get(("a", 1)) is None


def test_session_version_revocation_and_report_integrity(tmp_path: Path) -> None:
    db = Database(tmp_path / "linkguard.db")
    db.init_schema()
    db.ensure_bootstrap_credentials(
        admin_user="admin",
        admin_password="secret-password-123",
        extension_key="lg_ext_test_key_2",
    )

    signer = SessionSigner("super-secret-key-for-tests")
    v1 = db.get_session_version()
    tok = signer.sign("admin", ttl_seconds=60, version=v1)
    assert signer.verify(tok, expected_version=v1) == "admin"

    v2 = db.bump_session_version()
    assert v2 > v1
    assert signer.verify(tok, expected_version=v2) is None

    # Unknown verdict_id must be coerced cleanly to NULL without crashing FK constraint
    rid = db.create_report(
        verdict_id="nonexistent-verdict-id",
        url="https://unknown-verdict.example/login",
        domain="unknown-verdict.example",
        reported_verdict="suspicious",
        user_note="Missing verdict FK",
    )
    resolved = db.resolve_report(rid, action="approve_allowlist", note="Safe", resolved_by="admin")
    assert resolved is not None
    assert resolved["verdict_id"] is None
    assert resolved["status"] == "approved_allowlist"
    # Second resolution must not overwrite the already-resolved report
    second = db.resolve_report(rid, action="confirm_phishing", note="Dup", resolved_by="admin")
    assert second is not None
    assert second["status"] == "approved_allowlist"
