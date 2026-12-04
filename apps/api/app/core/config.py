"""Centralized configuration and settings management for SentinelTwin API.

Supports both `pydantic-settings` (if installed) and a robust pure-Pydantic 2.x
BaseSettings implementation with environment variable overrides and .env loading.
"""

from functools import lru_cache
import json
import os
from pathlib import Path
from typing import Any, List, Optional
from pydantic import BaseModel, Field, field_validator, model_validator


def _load_env_file(filepath: Path) -> dict[str, str]:
    """Parse a simple .env key-value file."""
    values: dict[str, str] = {}
    if not filepath.exists() or not filepath.is_file():
        return values
    try:
        with open(filepath, "r", encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if not line or line.startswith("#"):
                    continue
                if "=" in line:
                    key, val = line.split("=", 1)
                    key = key.strip()
                    val = val.strip().strip("'\"")
                    values[key] = val
    except Exception:
        pass
    return values


try:
    from pydantic_settings import BaseSettings as _PydanticBaseSettings
    from pydantic_settings import SettingsConfigDict

    class _BaseSettingsWrapper(_PydanticBaseSettings):
        model_config = SettingsConfigDict(
            env_file=".env",
            env_file_encoding="utf-8",
            extra="ignore",
            case_sensitive=True,
        )
except ImportError:
    class _BaseSettingsWrapper(BaseModel):  # type: ignore[no-redef]
        """Fallback BaseSettings using pure Pydantic 2.x BaseModel."""

        def __init__(self, **values: Any):
            # 1. Start with .env file values if present
            env_path = Path(".env")
            file_values = _load_env_file(env_path)
            
            # 2. Layer os.environ on top
            env_values = {k: v for k, v in os.environ.items()}
            
            merged = {**file_values, **env_values, **values}
            super().__init__(**merged)


class Settings(_BaseSettingsWrapper):
    """SentinelTwin Application Settings."""

    # Environment & Identification
    ENVIRONMENT: str = Field(default="development", description="Runtime environment")
    APP_NAME: str = Field(default="SentinelTwin API", description="Service name")
    APP_VERSION: str = Field(default="0.1.0", description="Semantic service version")
    DEBUG: bool = Field(default=False, description="Debug mode flag")

    # Security & Tokens
    SECRET_KEY: str = Field(
        default="default-insecure-secret-key-change-in-production-min32ch",
        description="Application cryptographic signing secret (min 32 chars)",
    )
    SENSOR_TOKEN: str = Field(
        default="default-sensor-auth-token-min16ch",
        description="Shared authentication secret for sensor ingest (min 16 chars)",
    )

    # Database (PostgreSQL with asyncpg)
    DATABASE_URL: str = Field(
        default="postgresql+asyncpg://postgres:postgres@localhost:5432/sentineltwin",
        description="Async PostgreSQL connection URL",
    )
    DB_POOL_SIZE: int = Field(default=10, gt=0, description="Database connection pool size")
    DB_MAX_OVERFLOW: int = Field(default=20, ge=0, description="Database pool max overflow")
    DB_POOL_TIMEOUT: int = Field(default=30, gt=0, description="Database pool checkout timeout (sec)")
    DB_POOL_RECYCLE: int = Field(default=1800, gt=0, description="Connection recycle interval (sec)")

    # CORS Allowlist
    CORS_ORIGINS: List[str] = Field(
        default_factory=lambda: [
            "http://localhost:3000",
            "http://localhost:5173",
            "tauri://localhost",
        ],
        description="Allowed CORS origin origins",
    )

    # Logging
    LOG_LEVEL: str = Field(default="INFO", description="Log level: DEBUG, INFO, WARNING, ERROR, CRITICAL")
    LOG_FORMAT: str = Field(default="json", description="Log format: json or text")

    # Middleware
    REQUEST_ID_HEADER: str = Field(default="X-Request-ID", description="HTTP Header for correlation ID")

    @field_validator("ENVIRONMENT")
    @classmethod
    def validate_environment(cls, v: str) -> str:
        allowed = {"development", "staging", "production", "testing"}
        v_clean = v.strip().lower()
        if v_clean not in allowed:
            raise ValueError(f"ENVIRONMENT must be one of {allowed}, got '{v}'")
        return v_clean

    @field_validator("SECRET_KEY")
    @classmethod
    def validate_secret_key(cls, v: str) -> str:
        if len(v) < 32:
            raise ValueError("SECRET_KEY must be at least 32 characters long")
        return v

    @field_validator("SENSOR_TOKEN")
    @classmethod
    def validate_sensor_token(cls, v: str) -> str:
        if len(v) < 16:
            raise ValueError("SENSOR_TOKEN must be at least 16 characters long")
        return v

    @field_validator("CORS_ORIGINS", mode="before")
    @classmethod
    def assemble_cors_origins(cls, v: Any) -> List[str]:
        if isinstance(v, str):
            v = v.strip()
            if v.startswith("[") and v.endswith("]"):
                try:
                    return json.loads(v)
                except Exception:
                    pass
            return [origin.strip() for origin in v.split(",") if origin.strip()]
        elif isinstance(v, list):
            return [str(item).strip() for item in v if item]
        return v

    @field_validator("LOG_LEVEL")
    @classmethod
    def validate_log_level(cls, v: str) -> str:
        allowed = {"DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"}
        v_upper = v.strip().upper()
        if v_upper not in allowed:
            raise ValueError(f"LOG_LEVEL must be one of {allowed}, got '{v}'")
        return v_upper

    @field_validator("LOG_FORMAT")
    @classmethod
    def validate_log_format(cls, v: str) -> str:
        allowed = {"json", "text"}
        v_lower = v.strip().lower()
        if v_lower not in allowed:
            raise ValueError(f"LOG_FORMAT must be one of {allowed}, got '{v}'")
        return v_lower

    @model_validator(mode="after")
    def validate_production_security(self) -> "Settings":
        if self.ENVIRONMENT == "production":
            insecure_defaults = [
                "default-insecure-secret-key-change-in-production-min32ch",
                "change-this-to-a-very-secure-secret-key-at-least-32-chars-long",
                "default-sensor-auth-token-min16ch",
                "change-this-sensor-token-min-16-chars",
            ]
            if self.SECRET_KEY in insecure_defaults or "change-this" in self.SECRET_KEY.lower():
                raise ValueError("Insecure default SECRET_KEY cannot be used in production environment")
            if self.SENSOR_TOKEN in insecure_defaults or "change-this" in self.SENSOR_TOKEN.lower():
                raise ValueError("Insecure default SENSOR_TOKEN cannot be used in production environment")
        return self


@lru_cache()
def get_settings() -> Settings:
    """Return cached application settings singleton."""
    return Settings()
