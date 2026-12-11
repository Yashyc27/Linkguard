from pathlib import Path

from linkguard.config import Settings, get_settings


def test_get_settings_defaults_from_base_dir(tmp_path: Path, monkeypatch) -> None:
    for var in (
        "LINKGUARD_HOST",
        "LINKGUARD_PORT",
        "LINKGUARD_DB_PATH",
        "LINKGUARD_MODELS_DIR",
        "LINKGUARD_RATE_LIMIT_PER_MIN",
        "LINKGUARD_SANDBOX_ENABLED",
    ):
        monkeypatch.delenv(var, raising=False)

    settings = get_settings(base_dir=tmp_path)
    assert isinstance(settings, Settings)
    assert settings.host == "127.0.0.1"
    assert settings.port == 8000
    assert settings.db_path == tmp_path / "data" / "linkguard.db"
    assert settings.models_dir == tmp_path / "models"
    assert settings.rate_limit_per_min == 120
    assert settings.sandbox_enabled is True


def test_get_settings_loads_dotenv_and_env_overrides(tmp_path: Path, monkeypatch) -> None:
    (tmp_path / ".env").write_text(
        "LINKGUARD_PORT=9100\nLINKGUARD_SANDBOX_ENABLED=false\nLINKGUARD_ADMIN_USER=secops\n",
        encoding="utf-8",
    )
    monkeypatch.setenv("LINKGUARD_PORT", "9200")

    settings = get_settings(base_dir=tmp_path)
    assert settings.port == 9200  # OS env beats .env
    assert settings.sandbox_enabled is False
    assert settings.admin_user == "secops"
