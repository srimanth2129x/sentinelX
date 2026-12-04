"""Unit tests for request correlation ID middleware."""

import uuid
from starlette.testclient import TestClient
from apps.api.app.main import create_app


def test_correlation_id_generated_when_missing():
    """Verify that a request without X-Request-ID gets an assigned UUID4 in response header."""
    app = create_app()
    client = TestClient(app)

    response = client.get("/api/v1/health/live")
    assert response.status_code == 200
    assert "X-Request-ID" in response.headers
    
    req_id = response.headers["X-Request-ID"]
    # Check that it's a valid UUID
    parsed = uuid.UUID(req_id)
    assert str(parsed) == req_id


def test_correlation_id_preserved_when_provided():
    """Verify that an incoming X-Request-ID is preserved across request lifecycle and returned."""
    app = create_app()
    client = TestClient(app)

    custom_id = "test-custom-correlation-id-12345"
    response = client.get("/api/v1/health/live", headers={"X-Request-ID": custom_id})
    assert response.status_code == 200
    assert response.headers["X-Request-ID"] == custom_id
