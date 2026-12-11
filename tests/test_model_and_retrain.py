from pathlib import Path

import pytest

from linkguard.db import Database
from linkguard.feeds import build_seed_dataset, load_public_feed
from linkguard.model_service import ModelManager


def test_seed_dataset_generation_and_public_feed_loader(tmp_path: Path) -> None:
    seed_csv = tmp_path / "seed_urls.csv"
    rows = build_seed_dataset(seed_csv)
    assert seed_csv.exists()
    assert len(rows) >= 1000
    labels = {r[1] for r in rows}
    assert labels == {0, 1}

    feed_file = tmp_path / "feed.txt"
    feed_file.write_text(
        "# comment line\nhttp://rnicrosoft-login.xyz/auth\nnot-a-url\nhttps://paypa1-verify.top/login\n",
        encoding="utf-8",
    )
    loaded = load_public_feed(str(feed_file))
    assert len(loaded) == 2
    assert all(lbl == 1 for _, lbl in loaded)


def test_train_stage_metrics_before_activation_and_predictions(tmp_path: Path) -> None:
    db = Database(tmp_path / "linkguard.db")
    db.init_schema()
    seed_csv = tmp_path / "seed_urls.csv"
    build_seed_dataset(seed_csv)

    models_dir = tmp_path / "models"
    manager = ModelManager(models_dir=models_dir, db=db)

    v1 = manager.train_candidate(seed_csv=seed_csv, feed_sources=[], include_console_feedback=False, version="v1.0.0")
    assert v1["status"] == "staged"
    assert v1["metrics"]["roc_auc"] >= 0.90
    assert v1["metrics"]["precision"] >= 0.85
    assert v1["metrics"]["recall"] >= 0.85
    assert manager.active_version is None

    manager.activate_model("v1.0.0")
    assert manager.active_version == "v1.0.0"

    # Official login pages should be safe; clear lookalike phishing should flag
    safe_res = manager.predict("https://login.microsoftonline.com/common/oauth2/authorize")
    assert safe_res["verdict"] == "safe"
    assert safe_res["score"] < 0.40

    phish_res = manager.predict("http://rnicrosoft-security-alert.xyz/login/verify")
    assert phish_res["verdict"] in ("phishing", "suspicious")
    assert phish_res["score"] >= 0.50
    assert len(phish_res["reasons"]) >= 1

    # Stage v2 with console feedback + local feed: active must remain v1.0.0 until activated
    vid = db.record_verdict(
        url="https://internal-payroll.acme-corp.example/login",
        canonical_url="https://internal-payroll.acme-corp.example/login",
        domain="internal-payroll.acme-corp.example",
        registered_domain="acme-corp.example",
        verdict="suspicious",
        score=0.55,
        verdict_source="model",
        model_version="v1.0.0",
        reasons=[],
        sandbox=None,
        client_source="extension",
        api_key_id=None,
    )
    rid = db.create_report(
        verdict_id=vid,
        url="https://internal-payroll.acme-corp.example/login",
        domain="internal-payroll.acme-corp.example",
        reported_verdict="suspicious",
        user_note="Legit company HR app",
    )
    db.resolve_report(rid, action="approve_allowlist", note="Verified", resolved_by="admin")

    feed_file = tmp_path / "feed.txt"
    feed_file.write_text("https://okta-sso-alert.cfd/signin\n", encoding="utf-8")

    v2 = manager.train_candidate(
        seed_csv=seed_csv,
        feed_sources=[str(feed_file)],
        include_console_feedback=True,
        version="v2.0.0",
    )
    assert v2["status"] == "staged"
    assert v2["source_summary"]["console_benign"] >= 1
    assert v2["source_summary"]["public_feed_phishing"] >= 1
    assert manager.active_version == "v1.0.0"  # Untouched before activation!

    # Activate v2 then roll back to v1.0.0
    manager.activate_model("v2.0.0")
    assert manager.active_version == "v2.0.0"
    manager.activate_model("v1.0.0")
    assert manager.active_version == "v1.0.0"
    assert manager.predict("https://www.google.com/")["verdict"] == "safe"

    with pytest.raises(ValueError):
        manager.train_candidate(seed_csv=seed_csv, version="../escape")
    with pytest.raises(ValueError):
        manager.activate_model("../escape")
