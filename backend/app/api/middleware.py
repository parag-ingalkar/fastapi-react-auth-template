"""Middleware that parses the access cookie once per request.

Two responsibilities:

1. **AuthContextMiddleware** - decode the access cookie (if present) and stash
   claims on ``request.state``. Never raises; route dependencies decide
   whether auth is required.
2. **CSRFMiddleware** - enforce the double-submit cookie pattern on unsafe
   HTTP methods for state-changing routes. Safe (GET/HEAD/OPTIONS) and the
   login + refresh entry points are exempt because they bootstrap the cookie.
"""

from __future__ import annotations

import secrets
from typing import Iterable

from starlette.middleware.base import BaseHTTPMiddleware
from starlette.requests import Request
from starlette.responses import JSONResponse, Response

from app.core.config import settings
from app.core.security import JWTError, decode_token

SAFE_METHODS = {"GET", "HEAD", "OPTIONS"}


class AuthContextMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, request: Request, call_next):
        token = request.cookies.get(settings.access_cookie_name)
        request.state.access_claims = None
        if token:
            try:
                payload = decode_token(token)
                if payload.get("type") == "access":
                    request.state.access_claims = payload
            except JWTError:
                request.state.access_claims = None
        return await call_next(request)


class CSRFMiddleware(BaseHTTPMiddleware):
    """Double-submit cookie CSRF check.

    Requires every unsafe request (POST/PUT/PATCH/DELETE) to send the
    ``X-CSRF-Token`` header matching the ``csrf_token`` cookie - except for
    a small allow-list of bootstrap endpoints.
    """

    def __init__(self, app, exempt_paths: Iterable[str] = ()):
        super().__init__(app)
        self._exempt = tuple(exempt_paths)

    async def dispatch(self, request: Request, call_next):
        if request.method in SAFE_METHODS:
            return await call_next(request)
        if any(request.url.path.startswith(p) for p in self._exempt):
            return await call_next(request)

        cookie_token = request.cookies.get(settings.csrf_cookie_name)
        header_token = request.headers.get(settings.csrf_header_name)
        if (
            not cookie_token
            or not header_token
            or not secrets.compare_digest(cookie_token, header_token)
        ):
            return JSONResponse(
                {"detail": "CSRF token missing or invalid"},
                status_code=403,
            )
        return await call_next(request)
