"""SQLAlchemy 2.x Async Engine, SessionMaker, and lifecycle dependency management."""

import asyncio
import logging
from typing import AsyncGenerator, Optional, Tuple
from sqlalchemy import text
from sqlalchemy.ext.asyncio import (
    AsyncEngine,
    AsyncSession,
    async_sessionmaker,
    create_async_engine,
)
from apps.api.app.core.config import Settings, get_settings

logger = logging.getLogger("sentineltwin.database")

_async_engine: Optional[AsyncEngine] = None
_session_factory: Optional[async_sessionmaker[AsyncSession]] = None


def get_engine(settings: Optional[Settings] = None) -> AsyncEngine:
    """Retrieve or initialize the global AsyncEngine."""
    global _async_engine
    if _async_engine is None:
        cfg = settings or get_settings()
        engine_kwargs = {
            "echo": cfg.DEBUG,
            "future": True,
        }
        
        # Configure connection pooling for PostgreSQL (QueuePool)
        if "postgresql" in cfg.DATABASE_URL:
            engine_kwargs.update({
                "pool_size": cfg.DB_POOL_SIZE,
                "max_overflow": cfg.DB_MAX_OVERFLOW,
                "pool_timeout": cfg.DB_POOL_TIMEOUT,
                "pool_recycle": cfg.DB_POOL_RECYCLE,
                "pool_pre_ping": True,
            })
            
        _async_engine = create_async_engine(cfg.DATABASE_URL, **engine_kwargs)
        logger.info(f"Initialized async database engine for {cfg.DATABASE_URL.split('@')[-1]}")
    return _async_engine


def get_session_factory(settings: Optional[Settings] = None) -> async_sessionmaker[AsyncSession]:
    """Retrieve or initialize the global async session factory."""
    global _session_factory
    if _session_factory is None:
        engine = get_engine(settings)
        _session_factory = async_sessionmaker(
            bind=engine,
            class_=AsyncSession,
            expire_on_commit=False,
            autoflush=False,
        )
    return _session_factory


async def close_db_engine() -> None:
    """Safely dispose of the database engine on application shutdown."""
    global _async_engine, _session_factory
    if _async_engine is not None:
        logger.info("Disposing async database engine...")
        await _async_engine.dispose()
        _async_engine = None
        _session_factory = None
        logger.info("Database engine disposed successfully.")


async def get_db() -> AsyncGenerator[AsyncSession, None]:
    """FastAPI dependency yielding an async database session per request."""
    factory = get_session_factory()
    async with factory() as session:
        try:
            yield session
            await session.commit()
        except Exception:
            await session.rollback()
            raise
        finally:
            await session.close()


async def check_db_health(timeout_seconds: float = 2.0) -> Tuple[bool, Optional[str]]:
    """Check connectivity to the database by executing SELECT 1 with a timeout.
    
    Returns:
        (is_healthy, error_message_if_unhealthy)
    """
    try:
        engine = get_engine()
        async with asyncio.timeout(timeout_seconds):
            async with engine.connect() as conn:
                await conn.execute(text("SELECT 1"))
        return True, None
    except Exception as e:
        logger.warning(f"Database readiness check failed: {str(e)}")
        return False, str(e)
