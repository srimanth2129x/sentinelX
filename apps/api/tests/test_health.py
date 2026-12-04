"""Unit tests for liveness and readiness health endpoints."""

from unittest.mock import AsyncMock, patch
from starlette.testclient import TestClient
from apps.api.app.main import create_app


def test_liveness_probe_returns_200(client):
    """GET /api/v1/health/live must always return 200 without checking database."""
    response = client.get("/api/v1/health/live")
    assert response.status_code == 200
    data = response.json()
    assert data["status"] == "ok"
    assert "app" in data
    assert "version" in data
    assert "environment" in data
    assert "timestamp" in data


@patch("apps.api.app.api.v1.health.check_db_health", new_callable=AsyncMock)
def test_readiness_probe_healthy(mock_check, client):
    """GET /api/v1/health/ready returns 200 OK when database is reachable."""
    mock_check.return_value = (True, None)

    response = client.get("/api/v1/health/ready")
    assert response.status_code == 200
    data = response.json()
    assert data["status"] == "ready"
    assert data["checks"]["database"]["status"] == "healthy"
    assert "error" not in data["checks"]["database"]


@patch("apps.api.app.api.v1.health.check_db_health", new_callable=AsyncMock)
def test_readiness_probe_unhealthy_safe_fallback(mock_check, client):
    """GET /api/v1/health/ready returns 503 safely without crashing when DB is unreachable."""
    mock_check.return_value = (False, "Connection to localhost:5432 refused")

    response = client.get("/api/v1/health/ready")
    assert response.status_code == 503
    data = response.json()
    assert data["status"] == "not_ready"
    assert data["checks"]["database"]["status"] == "unhealthy"
    assert "refused" in data["checks"]["database"]["error"]
