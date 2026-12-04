"""Unit tests for database session lifecycle and engine cleanup."""

from unittest.mock import AsyncMock, MagicMock, patch
import pytest
from apps.api.app.database.session import close_db_engine, get_db


@pytest.mark.asyncio
async def test_get_db_session_lifecycle_success():
    """Verify get_db commits and closes on successful execution."""
    mock_session = AsyncMock()
    mock_factory = MagicMock(return_value=mock_session)
    mock_session.__aenter__.return_value = mock_session
    mock_session.__aexit__.return_value = None

    with patch("apps.api.app.database.session.get_session_factory", return_value=mock_factory):
        gen = get_db()
        session = await gen.asend(None)
        assert session == mock_session

        # Advance generator to simulate successful dependency exit
        with pytest.raises(StopAsyncIteration):
            await gen.asend(None)

        mock_session.commit.assert_awaited_once()
        mock_session.close.assert_awaited_once()
        mock_session.rollback.assert_not_awaited()


@pytest.mark.asyncio
async def test_get_db_session_lifecycle_rollback_on_error():
    """Verify get_db rolls back and closes on exception."""
    mock_session = AsyncMock()
    mock_factory = MagicMock(return_value=mock_session)
    mock_session.__aenter__.return_value = mock_session
    mock_session.__aexit__.return_value = None

    with patch("apps.api.app.database.session.get_session_factory", return_value=mock_factory):
        gen = get_db()
        session = await gen.asend(None)
        assert session == mock_session

        # Advance generator with an exception
        with pytest.raises(RuntimeError, match="Operation failed"):
            await gen.athrow(RuntimeError("Operation failed"))

        mock_session.rollback.assert_awaited_once()
        mock_session.close.assert_awaited_once()
        mock_session.commit.assert_not_awaited()


@pytest.mark.asyncio
async def test_close_db_engine_disposal():
    """Verify close_db_engine disposes active engine gracefully."""
    mock_engine = AsyncMock()
    with patch("apps.api.app.database.session._async_engine", mock_engine):
        await close_db_engine()
        mock_engine.dispose.assert_awaited_once()
