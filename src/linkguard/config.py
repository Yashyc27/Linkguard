"""Application settings loaded from environment variables and optional .env file."""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

from dotenv import dotenv_values


def _parse_bool(value: str | None, default: bool) -> bool:
    if value is None or value == "":
        return default
    return value.strip().lower() in {"1", "true", "yes", "on"}


def _parse_int(value: str | None, default: int) -> int:
    if value is None or value.strip() == "":
        return default
    return int(value.strip())


def _parse_float(value: str | None, default: float) -> float:
    if value is None or value.strip() == "":
        return default
    return float(value.strip())


@dataclass(frozen=True)
class Settings:
    """Runtime configuration for LinkGuard server and CLI."""

    base_dir: Path
    host: str
    port: int
    data_dir: Path
    db_path: Path
    models_dir: Path
    admin_user: str
    admin_password: str | None
    extension_key: str | None
    session_secret: str | None
    rate_limit_per_min: int
    sandbox_rate_limit_per_min: int
    cache_ttl_seconds: int
    cache_max_size: int
    sandbox_enabled: bool
    sandbox_timeout_ms: int
    sandbox_max_bytes: int
    sandbox_no_sandbox: bool
    phishing_threshold: float
    suspicious_threshold: float


def get_settings(base_dir: Path | None = None) -> Settings:
    """Resolve configuration from OS environment variables over .env defaults."""
    root = (base_dir or Path.cwd()).resolve()
    dotenv_path = root / ".env"
    file_env = dotenv_values(dotenv_path) if dotenv_path.exists() else {}

    def env_get(key: str) -> str | None:
        if key in os.environ:
            return os.environ[key]
        val = file_env.get(key)
        return str(val) if val is not None else None

    data_dir = Path(env_get("LINKGUARD_DATA_DIR") or (root / "data")).resolve()
    db_path = Path(env_get("LINKGUARD_DB_PATH") or (data_dir / "linkguard.db")).resolve()
    models_dir = Path(env_get("LINKGUARD_MODELS_DIR") or (root / "models")).resolve()

    return Settings(
        base_dir=root,
        host=(env_get("LINKGUARD_HOST") or "127.0.0.1").strip(),
        port=_parse_int(env_get("LINKGUARD_PORT"), 8000),
        data_dir=data_dir,
        db_path=db_path,
        models_dir=models_dir,
        admin_user=(env_get("LINKGUARD_ADMIN_USER") or "admin").strip() or "admin",
        admin_password=env_get("LINKGUARD_ADMIN_PASSWORD") or None,
        extension_key=env_get("LINKGUARD_EXTENSION_KEY") or None,
        session_secret=env_get("LINKGUARD_SESSION_SECRET") or None,
        rate_limit_per_min=_parse_int(env_get("LINKGUARD_RATE_LIMIT_PER_MIN"), 120),
        sandbox_rate_limit_per_min=_parse_int(env_get("LINKGUARD_SANDBOX_RATE_LIMIT_PER_MIN"), 20),
        cache_ttl_seconds=_parse_int(env_get("LINKGUARD_CACHE_TTL_SECONDS"), 300),
        cache_max_size=_parse_int(env_get("LINKGUARD_CACHE_MAX_SIZE"), 2048),
        sandbox_enabled=_parse_bool(env_get("LINKGUARD_SANDBOX_ENABLED"), True),
        sandbox_timeout_ms=_parse_int(env_get("LINKGUARD_SANDBOX_TIMEOUT_MS"), 6000),
        sandbox_max_bytes=_parse_int(env_get("LINKGUARD_SANDBOX_MAX_BYTES"), 2_097_152),
        sandbox_no_sandbox=_parse_bool(env_get("LINKGUARD_SANDBOX_NO_SANDBOX"), False),
        phishing_threshold=_parse_float(env_get("LINKGUARD_PHISHING_THRESHOLD"), 0.70),
        suspicious_threshold=_parse_float(env_get("LINKGUARD_SUSPICIOUS_THRESHOLD"), 0.45),
    )
