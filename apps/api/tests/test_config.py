"""Unit tests for configuration, settings, and secret validation."""

import pytest
from pydantic import ValidationError
from apps.api.app.core.config import Settings


def test_valid_settings_initialization():
    """Verify settings initialize correctly with valid parameters."""
    cfg = Settings(
        ENVIRONMENT="development",
        SECRET_KEY="a-very-long-and-secure-secret-key-32-chars!",
        SENSOR_TOKEN="a-valid-sensor-token-16-chars",
        DATABASE_URL="postgresql+asyncpg://user:pass@localhost:5432/db",
    )
    assert cfg.ENVIRONMENT == "development"
    assert cfg.SECRET_KEY == "a-very-long-and-secure-secret-key-32-chars!"
    assert cfg.SENSOR_TOKEN == "a-valid-sensor-token-16-chars"
    assert cfg.DB_POOL_SIZE == 10
    assert cfg.DB_MAX_OVERFLOW == 20


def test_invalid_secret_key_length():
    """Verify ValueError when SECRET_KEY is shorter than 32 characters."""
    with pytest.raises(ValidationError) as exc_info:
        Settings(
            SECRET_KEY="short-secret-key",
            SENSOR_TOKEN="a-valid-sensor-token-16-chars",
        )
    assert "SECRET_KEY must be at least 32 characters long" in str(exc_info.value)


def test_invalid_sensor_token_length():
    """Verify ValueError when SENSOR_TOKEN is shorter than 16 characters."""
    with pytest.raises(ValidationError) as exc_info:
        Settings(
            SECRET_KEY="a-very-long-and-secure-secret-key-32-chars!",
            SENSOR_TOKEN="short-token",
        )
    assert "SENSOR_TOKEN must be at least 16 characters long" in str(exc_info.value)


def test_invalid_log_level():
    """Verify ValueError when LOG_LEVEL is invalid."""
    with pytest.raises(ValidationError) as exc_info:
        Settings(
            SECRET_KEY="a-very-long-and-secure-secret-key-32-chars!",
            SENSOR_TOKEN="a-valid-sensor-token-16-chars",
            LOG_LEVEL="INVALID_LEVEL",
        )
    assert "LOG_LEVEL must be one of" in str(exc_info.value)


def test_invalid_log_format():
    """Verify ValueError when LOG_FORMAT is invalid."""
    with pytest.raises(ValidationError) as exc_info:
        Settings(
            SECRET_KEY="a-very-long-and-secure-secret-key-32-chars!",
            SENSOR_TOKEN="a-valid-sensor-token-16-chars",
            LOG_FORMAT="yaml",
        )
    assert "LOG_FORMAT must be one of" in str(exc_info.value)


def test_cors_origins_parsing():
    """Verify CORS_ORIGINS handles comma-separated string, JSON array string, and lists."""
    # Comma-separated string
    cfg1 = Settings(
        SECRET_KEY="a-very-long-and-secure-secret-key-32-chars!",
        SENSOR_TOKEN="a-valid-sensor-token-16-chars",
        CORS_ORIGINS="http://localhost:3000, https://app.sentineltwin.com",
    )
    assert cfg1.CORS_ORIGINS == ["http://localhost:3000", "https://app.sentineltwin.com"]

    # JSON array string
    cfg2 = Settings(
        SECRET_KEY="a-very-long-and-secure-secret-key-32-chars!",
        SENSOR_TOKEN="a-valid-sensor-token-16-chars",
        CORS_ORIGINS='["http://localhost:5173", "tauri://localhost"]',
    )
    assert cfg2.CORS_ORIGINS == ["http://localhost:5173", "tauri://localhost"]


def test_production_insecure_defaults_rejected():
    """Verify that insecure default keys are rejected in production environment."""
    with pytest.raises(ValidationError) as exc_info:
        Settings(
            ENVIRONMENT="production",
            SECRET_KEY="change-this-to-a-very-secure-secret-key-at-least-32-chars-long",
            SENSOR_TOKEN="a-valid-sensor-token-16-chars",
        )
    assert "Insecure default SECRET_KEY" in str(exc_info.value)

    with pytest.raises(ValidationError) as exc_info2:
        Settings(
            ENVIRONMENT="production",
            SECRET_KEY="production-secure-random-key-with-sufficient-length-32",
            SENSOR_TOKEN="change-this-sensor-token-min-16-chars",
        )
    assert "Insecure default SENSOR_TOKEN" in str(exc_info2.value)
