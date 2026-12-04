"""Unit tests for centralized exception handlers and error formatting."""

from fastapi import APIRouter
import pytest
from starlette.testclient import TestClient
from apps.api.app.core.exceptions import (
    AppException,
    AuthenticationError,
    DatabaseConnectionError,
    EntityNotFoundError,
    ValidationError,
)
from apps.api.app.main import create_app

# Create a test router with error-triggering endpoints
error_router = APIRouter(prefix="/test-errors")


@error_router.get("/app-error")
async def trigger_app_error():
    raise AppException(message="Custom business error", code="CUSTOM_CODE", status_code=400, details={"reason": "bad_input"})


@error_router.get("/not-found")
async def trigger_not_found():
    raise EntityNotFoundError(message="User not found", details={"user_id": 42})


@error_router.get("/auth-error")
async def trigger_auth_error():
    raise AuthenticationError(message="Invalid bearer token")


@error_router.get("/db-error")
async def trigger_db_error():
    raise DatabaseConnectionError(message="Database pool exhausted")


@error_router.get("/unhandled-error")
async def trigger_unhandled_error():
    # Simulate an unexpected bug (ZeroDivisionError)
    return 1 / 0


@pytest.fixture
def error_client():
    app = create_app()
    app.include_router(error_router)
    return TestClient(app, raise_server_exceptions=False)


def test_app_exception_formatting(error_client):
    """Verify AppException returns custom status code and structured JSON body."""
    response = error_client.get("/test-errors/app-error")
    assert response.status_code == 400
    data = response.json()
    assert "error" in data
    assert data["error"]["code"] == "CUSTOM_CODE"
    assert data["error"]["message"] == "Custom business error"
    assert data["error"]["details"] == {"reason": "bad_input"}
    assert data["error"]["request_id"] is not None


def test_entity_not_found_formatting(error_client):
    """Verify EntityNotFoundError returns 404 with structured error."""
    response = error_client.get("/test-errors/not-found")
    assert response.status_code == 404
    data = response.json()
    assert data["error"]["code"] == "NOT_FOUND"
    assert data["error"]["message"] == "User not found"
    assert data["error"]["details"] == {"user_id": 42}


def test_auth_error_formatting(error_client):
    """Verify AuthenticationError returns 401 with AUTHENTICATION_FAILED code."""
    response = error_client.get("/test-errors/auth-error")
    assert response.status_code == 401
    data = response.json()
    assert data["error"]["code"] == "AUTHENTICATION_FAILED"


def test_database_connection_error_formatting(error_client):
    """Verify DatabaseConnectionError returns 503 with DATABASE_UNAVAILABLE."""
    response = error_client.get("/test-errors/db-error")
    assert response.status_code == 503
    data = response.json()
    assert data["error"]["code"] == "DATABASE_UNAVAILABLE"


def test_unhandled_exception_formatting_safe(error_client):
    """Verify unhandled exception returns 500 without leaking stack traces."""
    response = error_client.get("/test-errors/unhandled-error")
    assert response.status_code == 500
    data = response.json()
    assert data["error"]["code"] == "INTERNAL_SERVER_ERROR"
    assert "ZeroDivisionError" not in data["error"]["message"]
    assert "traceback" not in data["error"]
    assert data["error"]["request_id"] is not None
