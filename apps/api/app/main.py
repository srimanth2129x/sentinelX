"""FastAPI application entry point for SentinelTwin Central API."""

from contextlib import asynccontextmanager
import logging
from typing import AsyncGenerator
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from apps.api.app.api.v1.router import v1_router
from apps.api.app.core.config import get_settings
from apps.api.app.core.exceptions import register_exception_handlers
from apps.api.app.core.logging import setup_logging
from apps.api.app.database.session import close_db_engine
from apps.api.app.middleware.correlation import CorrelationIdMiddleware

logger = logging.getLogger("sentineltwin.main")


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncGenerator[None, None]:
    """Lifespan manager for application startup and graceful shutdown."""
    settings = get_settings()
    # 1. Setup structured logging
    setup_logging(settings)
    logger.info(f"Starting {settings.APP_NAME} v{settings.APP_VERSION} [{settings.ENVIRONMENT}]")

    try:
        yield
    finally:
        # 2. Cleanup resources on shutdown
        logger.info("Initiating graceful shutdown...")
        await close_db_engine()
        logger.info("Application shutdown complete.")


def create_app() -> FastAPI:
    """Factory function to build and configure the FastAPI application."""
    settings = get_settings()

    app = FastAPI(
        title=settings.APP_NAME,
        version=settings.APP_VERSION,
        description="SentinelTwin Central Cybersecurity Monitoring & Threat Intelligence Platform",
        docs_url="/docs" if settings.ENVIRONMENT != "production" else None,
        redoc_url="/redoc" if settings.ENVIRONMENT != "production" else None,
        lifespan=lifespan,
    )

    # Register Correlation ID middleware
    app.add_middleware(CorrelationIdMiddleware, header_name=settings.REQUEST_ID_HEADER)

    # Register CORS middleware
    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.CORS_ORIGINS,
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
        expose_headers=[settings.REQUEST_ID_HEADER],
    )

    # Register Centralized Exception Handlers
    register_exception_handlers(app)

    # Include API Routers under /api
    app.include_router(v1_router, prefix="/api")

    return app


app = create_app()
