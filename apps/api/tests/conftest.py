"""Pytest fixtures and test environment configuration."""

import os
import sys
from unittest.mock import AsyncMock, patch
import pytest
from starlette.testclient import TestClient

# Ensure root directory is on sys.path
root_dir = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", ".."))
if root_dir not in sys.path:
    sys.path.insert(0, root_dir)

from apps.api.app.core.config import Settings, get_settings
from apps.api.app.main import create_app


@pytest.fixture(autouse=True)
def override_test_env(monkeypatch):
    """Set deterministic test environment variables."""
    monkeypatch.setenv("ENVIRONMENT", "testing")
    monkeypatch.setenv("SECRET_KEY", "test-secret-key-that-is-at-least-32-characters-long!")
    monkeypatch.setenv("SENSOR_TOKEN", "test-sensor-token-min-16ch")
    monkeypatch.setenv("DATABASE_URL", "postgresql+asyncpg://postgres:postgres@localhost:5432/sentineltwin_test")
    monkeypatch.setenv("LOG_LEVEL", "INFO")
    monkeypatch.setenv("LOG_FORMAT", "text")
    get_settings.cache_clear()
    yield
    get_settings.cache_clear()


@pytest.fixture
def app():
    """Create a new FastAPI application instance for testing."""
    return create_app()


@pytest.fixture
def client(app):
    """Create a Starlette/FastAPI TestClient."""
    return TestClient(app, raise_server_exceptions=False)
