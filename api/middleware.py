"""Observability, Request-ID Propagation, Body-Size & Redaction Middleware (Phase 9)."""

from __future__ import annotations

import contextvars
import logging
import time
from typing import Any
import uuid

from fastapi import Request, Response, status
from fastapi.responses import JSONResponse
from starlette.middleware.base import BaseHTTPMiddleware

import config
from api.exceptions import build_error_body

request_id_ctx: contextvars.ContextVar[str] = contextvars.ContextVar(
    "request_id", default="-"
)

logger = logging.getLogger("aiops.api.middleware")


class RequestIDLogFilter(logging.Filter):
    """Inject current request_id from contextvars into all application log records."""

    def filter(self, record: logging.LogRecord) -> bool:
        record.request_id = request_id_ctx.get("-")
        return True


def install_request_id_log_filter() -> None:
    """Attach RequestIDLogFilter once to the root logger."""
    root = logging.getLogger()
    if not any(isinstance(f, RequestIDLogFilter) for f in root.filters):
        root.addFilter(RequestIDLogFilter())


class SecurityAndObservabilityMiddleware(BaseHTTPMiddleware):
    """Propagates X-Request-ID, enforces max body size, and logs safely."""

    async def dispatch(self, request: Request, call_next: Any) -> Response:
        req_id = request.headers.get("X-Request-ID") or uuid.uuid4().hex
        token = request_id_ctx.set(req_id)
        request.state.request_id = req_id
        start_time = time.perf_counter()

        # Enforce maximum request body size before reading/routing
        content_len = request.headers.get("content-length")
        if content_len is not None:
            try:
                if int(content_len) > config.MAX_REQUEST_BODY_BYTES:
                    request_id_ctx.reset(token)
                    return JSONResponse(
                        status_code=status.HTTP_413_CONTENT_TOO_LARGE,
                        content=build_error_body(
                            code="PAYLOAD_TOO_LARGE",
                            message=(
                                f"Request body exceeds maximum allowed size "
                                f"({config.MAX_REQUEST_BODY_BYTES} bytes)."
                            ),
                        ),
                        headers={"X-Request-ID": req_id},
                    )
            except ValueError:
                pass

        body_bytes = await request.body()
        if len(body_bytes) > config.MAX_REQUEST_BODY_BYTES:
            request_id_ctx.reset(token)
            return JSONResponse(
                status_code=status.HTTP_413_CONTENT_TOO_LARGE,
                content=build_error_body(
                    code="PAYLOAD_TOO_LARGE",
                    message=(
                        f"Request body exceeds maximum allowed size "
                        f"({config.MAX_REQUEST_BODY_BYTES} bytes)."
                    ),
                ),
                headers={"X-Request-ID": req_id},
            )

        client_ip = request.client.host if request.client else "unknown"
        try:
            response = await call_next(request)
        finally:
            duration_ms = round((time.perf_counter() - start_time) * 1000.0, 2)
            principal = getattr(request.state, "principal", None)
            uid = getattr(principal, "user_id", None) if principal else None
            request_id_ctx.reset(token)

        response.headers["X-Request-ID"] = req_id
        response.headers["X-Process-Time-Ms"] = str(duration_ms)
        # Never log Authorization, X-Chaos-Token, passwords, or request bodies
        logger.info(
            "req_id=%s %s %s status=%d duration_ms=%.2f client=%s user_id=%s",
            req_id,
            request.method,
            request.url.path,
            response.status_code,
            duration_ms,
            client_ip,
            uid,
        )
        return response
