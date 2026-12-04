"""Health and readiness probes for SentinelTwin API."""

from datetime import datetime, timezone
import logging
from typing import Any, Dict
from fastapi import APIRouter, Response, status
from apps.api.app.core.config import get_settings
from apps.api.app.database.session import check_db_health

logger = logging.getLogger("sentineltwin.health")
router = APIRouter(prefix="/health", tags=["Health"])


@router.get("/live", summary="Liveness probe", status_code=status.HTTP_200_OK)
async def liveness_check() -> Dict[str, Any]:
    """Liveness probe.
    
    Returns 200 immediately if the API process is alive and responsive.
    Does not verify external dependencies such as the database.
    """
    settings = get_settings()
    return {
        "status": "ok",
        "app": settings.APP_NAME,
        "version": settings.APP_VERSION,
        "environment": settings.ENVIRONMENT,
        "timestamp": datetime.now(timezone.utc).isoformat(),
    }


@router.get("/ready", summary="Readiness probe")
async def readiness_check(response: Response) -> Dict[str, Any]:
    """Readiness probe.
    
    Verifies real dependency status (e.g. PostgreSQL connectivity).
    Returns:
        - 200 OK when all critical dependencies are healthy.
        - 503 SERVICE UNAVAILABLE when critical dependencies (such as PostgreSQL) are unreachable.
    Safe against crashes or unhandled exceptions when dependencies are offline.
    """
    settings = get_settings()
    db_healthy, db_error = await check_db_health(timeout_seconds=2.0)

    checks: Dict[str, Any] = {
        "database": {
            "status": "healthy" if db_healthy else "unhealthy",
        }
    }
    if not db_healthy:
        checks["database"]["error"] = db_error

    is_ready = db_healthy
    if not is_ready:
        response.status_code = status.HTTP_503_SERVICE_UNAVAILABLE
    else:
        response.status_code = status.HTTP_200_OK

    return {
        "status": "ready" if is_ready else "not_ready",
        "app": settings.APP_NAME,
        "version": settings.APP_VERSION,
        "environment": settings.ENVIRONMENT,
        "checks": checks,
        "timestamp": datetime.now(timezone.utc).isoformat(),
    }
