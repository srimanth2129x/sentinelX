"""Request ID and correlation tracking middleware for SentinelTwin API."""

from contextvars import ContextVar
import uuid
from typing import Callable, Optional
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.requests import Request
from starlette.responses import Response

REQUEST_ID_CTX_KEY = "request_id"
_request_id_ctx_var: ContextVar[Optional[str]] = ContextVar(REQUEST_ID_CTX_KEY, default=None)


def get_request_id() -> Optional[str]:
    """Retrieve the current request's correlation ID from context."""
    return _request_id_ctx_var.get()


class CorrelationIdMiddleware(BaseHTTPMiddleware):
    """Middleware that assigns or extracts a correlation ID for each incoming request."""

    def __init__(self, app, header_name: str = "X-Request-ID"):
        super().__init__(app)
        self.header_name = header_name

    async def dispatch(self, request: Request, call_next: Callable) -> Response:
        # Extract incoming header or generate a new UUID4
        request_id = request.headers.get(self.header_name)
        if not request_id or not request_id.strip():
            request_id = str(uuid.uuid4())
        else:
            request_id = request_id.strip()

        # Set context variable and request state
        token = _request_id_ctx_var.set(request_id)
        request.state.request_id = request_id

        try:
            response = await call_next(request)
            response.headers[self.header_name] = request_id
            return response
        finally:
            _request_id_ctx_var.reset(token)
