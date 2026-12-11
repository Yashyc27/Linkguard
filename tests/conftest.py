"""Shared test configuration and factory fixtures for LinkGuard test suites."""

from __future__ import annotations

from collections.abc import Callable
from pathlib import Path

import pytest

from linkguard.config import Settings
from linkguard.db import Database
from linkguard.feeds import build_seed_dataset
from linkguard.model_service import ModelManager


def build_test_settings(
    tmp_path: Path,
    *,
    port: int = 8000,
    rate_limit: int = 100,
    sandbox_rate_limit: int = 10,
    admin_password: str = "admin-test-password",
    extension_key: str = "lg_ext_test_secret",
    session_secret: str = "test-session-secret",
    phishing_threshold: float = 0.70,
    suspicious_threshold: float = 0.45,
) -> Settings:
    """Create isolated database, trained model, and settings under tmp_path."""
    data_dir = tmp_path / "data"
    models_dir = tmp_path / "models"
    seed_csv = data_dir / "seed_urls.csv"
    build_seed_dataset(seed_csv, n_samples=400)
    db = Database(data_dir / "linkguard.db")
    db.init_schema()
    db.ensure_bootstrap_credentials(
        admin_user="admin",
        admin_password=admin_password,
        extension_key=extension_key,
    )
    mgr = ModelManager(models_dir=models_dir, db=db)
    mgr.train_candidate(seed_csv=seed_csv, feed_sources=[], include_console_feedback=False, version="v1.0.0")
    mgr.activate_model("v1.0.0")

    return Settings(
        base_dir=tmp_path,
        host="127.0.0.1",
        port=port,
        data_dir=data_dir,
        db_path=data_dir / "linkguard.db",
        models_dir=models_dir,
        admin_user="admin",
        admin_password=admin_password,
        extension_key=extension_key,
        session_secret=session_secret,
        rate_limit_per_min=rate_limit,
        sandbox_rate_limit_per_min=sandbox_rate_limit,
        cache_ttl_seconds=300,
        cache_max_size=128,
        sandbox_enabled=True,
        sandbox_timeout_ms=4000,
        sandbox_max_bytes=1_000_000,
        sandbox_no_sandbox=False,
        phishing_threshold=phishing_threshold,
        suspicious_threshold=suspicious_threshold,
    )


@pytest.fixture
def make_settings(tmp_path: Path) -> Callable[..., Settings]:
    """Return a factory creating isolated Settings backed by pytest's tmp_path."""
    def _factory(**kwargs) -> Settings:
        return build_test_settings(tmp_path, **kwargs)

    return _factory
