"""Production configuration validation tests."""

from __future__ import annotations

import pytest

from config import settings


def test_production_configuration_rejects_missing_auth_secret(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(settings, "APP_ENV", "production")
    monkeypatch.setattr(settings, "AUTH_REQUIRED", True)
    monkeypatch.setattr(settings, "_JWT_SECRET_KEY_WAS_SET", False)
    monkeypatch.setattr(
        settings,
        "DATABASE_URL",
        "postgresql://user:longpassword123456789@localhost/app",
    )
    monkeypatch.setattr(settings, "CHAOS_ENABLED", False)

    with pytest.raises(RuntimeError, match="JWT_SECRET_KEY") as exc:
        settings.validate_runtime_configuration()

    assert "longpassword123456789" not in str(exc.value)


def test_production_configuration_accepts_strong_required_values(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(settings, "APP_ENV", "production")
    monkeypatch.setattr(settings, "AUTH_REQUIRED", True)
    monkeypatch.setattr(settings, "JWT_SECRET_KEY", "a" * 64)
    monkeypatch.setattr(settings, "_JWT_SECRET_KEY_WAS_SET", True)
    monkeypatch.setattr(
        settings,
        "DATABASE_URL",
        "postgresql://aiops:" + ("b" * 32) + "@localhost/aiops",
    )
    monkeypatch.setattr(settings, "CHAOS_ENABLED", True)
    monkeypatch.setattr(settings, "CHAOS_API_TOKEN", "c" * 64)

    settings.validate_runtime_configuration()
