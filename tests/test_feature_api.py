"""Integration tests for Phase 5 Feature Engineering API endpoints."""

from __future__ import annotations

from pathlib import Path
from unittest.mock import AsyncMock, patch

import pytest
from fastapi.testclient import TestClient

import config
from api.app import app, service, scheduler
from api.feature_router import set_feature_repository
from database.db import init_db
from database.feature_repository import FeatureRepository

# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------


@pytest.fixture
def feature_api_client(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    """Isolated TestClient with feature repository backed by temp SQLite DB."""
    db_file = tmp_path / "feature_api_test.db"
    init_db(db_file)
    service.db_path = db_file
    scheduler.db_path = db_file

    monkeypatch.setattr(config, "CHAOS_ENABLED", False)
    monkeypatch.setattr(config, "FEATURE_SCHEDULER_ENABLED", False)
    monkeypatch.setattr(config, "CHAOS_API_TOKEN", "test-feature-api-token")

    # Wire a fresh repo pointing at the isolated DB
    repo = FeatureRepository(db_url_or_path=str(db_file))
    set_feature_repository(repo)

    # Suppress lifespan background tasks
    with patch.object(scheduler, "start"):
        with patch.object(scheduler, "stop", new_callable=AsyncMock):
            with TestClient(app, raise_server_exceptions=True) as client:
                yield client, repo


# ---------------------------------------------------------------------------
# GET /api/features/statistics
# ---------------------------------------------------------------------------


def test_get_feature_statistics_empty(feature_api_client):
    client, repo = feature_api_client
    resp = client.get("/api/features/statistics")
    assert resp.status_code == 200
    data = resp.json()
    assert "total_feature_records" in data
    assert data["total_feature_records"] == 0
    assert "anomalous_windows" in data
    assert "normal_windows" in data
    assert "unlabeled_windows" in data
    assert "windows_by_duration_seconds" in data


# ---------------------------------------------------------------------------
# GET /api/features/latest
# ---------------------------------------------------------------------------


def test_get_latest_features_empty(feature_api_client):
    client, repo = feature_api_client
    resp = client.get("/api/features/latest")
    assert resp.status_code == 200
    assert resp.json() == []


def test_get_latest_features_with_window_duration_filter(feature_api_client):
    client, repo = feature_api_client
    resp = client.get("/api/features/latest?window_duration=300")
    assert resp.status_code == 200
    assert isinstance(resp.json(), list)


def test_get_latest_features_pagination(feature_api_client):
    client, repo = feature_api_client
    resp = client.get("/api/features/latest?limit=5&offset=0")
    assert resp.status_code == 200
    assert isinstance(resp.json(), list)


# ---------------------------------------------------------------------------
# GET /api/features/website/{website_id}
# ---------------------------------------------------------------------------


def test_get_website_features_missing_website(feature_api_client):
    """404 for a website that does not exist in the DB."""
    client, repo = feature_api_client
    resp = client.get("/api/features/website/9999")
    assert resp.status_code == 404


def test_get_website_features_valid(feature_api_client):
    """200 for an existing website (even with no features yet)."""
    client, repo = feature_api_client
    import asyncio
    from sqlalchemy import text

    async def _insert():
        await repo.init_tables()
        async with repo.engine.begin() as conn:
            await conn.execute(
                text(
                    "INSERT OR IGNORE INTO websites "
                    "(id, name, url, is_active, check_interval, created_at, updated_at) "
                    "VALUES (1, 'Test', 'http://test.local', 1, 60, "
                    "'2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z')"
                )
            )

    asyncio.run(_insert())

    resp = client.get("/api/features/website/1")
    assert resp.status_code == 200
    assert isinstance(resp.json(), list)


# ---------------------------------------------------------------------------
# GET /api/features/website/{website_id}/history
# ---------------------------------------------------------------------------


def test_get_website_feature_history_missing(feature_api_client):
    client, repo = feature_api_client
    resp = client.get("/api/features/website/9999/history")
    assert resp.status_code == 404


# ---------------------------------------------------------------------------
# POST /api/features/process — auth tests
# ---------------------------------------------------------------------------


def test_process_requires_auth(feature_api_client):
    """POST /api/features/process without token → 401."""
    client, repo = feature_api_client
    resp = client.post("/api/features/process", json={})
    assert resp.status_code == 401


def test_process_with_wrong_token(feature_api_client):
    client, repo = feature_api_client
    resp = client.post(
        "/api/features/process",
        json={},
        headers={"X-Chaos-Token": "wrong-token"},
    )
    assert resp.status_code == 401


def test_process_with_bearer_token(feature_api_client):
    """POST /api/features/process with correct Bearer token succeeds."""
    client, repo = feature_api_client
    # With no active websites, should return 200 with 0 processed
    resp = client.post(
        "/api/features/process",
        json={},
        headers={"Authorization": "Bearer test-feature-api-token"},
    )
    assert resp.status_code == 200
    data = resp.json()
    assert "websites_processed" in data
    assert "total_windows_computed" in data


def test_process_with_x_chaos_token(feature_api_client):
    client, repo = feature_api_client
    resp = client.post(
        "/api/features/process",
        json={"reprocess": False},
        headers={"X-Chaos-Token": "test-feature-api-token"},
    )
    assert resp.status_code == 200


def test_process_with_explicit_window_durations(feature_api_client):
    client, repo = feature_api_client
    resp = client.post(
        "/api/features/process",
        json={"window_durations": [60, 300]},
        headers={"X-Chaos-Token": "test-feature-api-token"},
    )
    assert resp.status_code == 200
    data = resp.json()
    assert "total_inserted" in data


def test_process_with_nonexistent_website_id(feature_api_client):
    """Processing a website_id that doesn't exist should return 500 or error gracefully."""
    client, repo = feature_api_client
    resp = client.post(
        "/api/features/process",
        json={"website_id": 99999},
        headers={"X-Chaos-Token": "test-feature-api-token"},
    )
    # May return 500 (website not found in pipeline) or 404
    assert resp.status_code in (404, 500)
