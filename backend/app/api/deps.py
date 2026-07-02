"""Dependency-based token validation for protected routes.

We expose `get_current_user` as a FastAPI dependency - the idiomatic way to
gate a route. A complementary middleware (``app.api.middleware.AuthContext``)
parses the access cookie once per request and attaches the claims to
``request.state``; the dependency falls back to re-parsing for cases where
the middleware isn't in front of a particular route.
"""

from __future__ import annotations

from fastapi import Cookie, Depends, HTTPException, Request, status

from app.core.config import settings
from app.core.security import JWTError, decode_token
from app.services.user_store import User, user_store


def _unauthorized(detail: str = "Not authenticated") -> HTTPException:
    return HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail=detail,
        headers={"WWW-Authenticate": "Bearer"},
    )


def get_access_payload(
    request: Request,
    access_token: str | None = Cookie(default=None, alias=None),
) -> dict:
    # Prefer claims already attached by the middleware.
    claims = getattr(request.state, "access_claims", None)
    if claims:
        return claims

    token = request.cookies.get(settings.access_cookie_name)
    if not token:
        raise _unauthorized()
    try:
        payload = decode_token(token)
    except JWTError as exc:  # noqa: BLE001
        raise _unauthorized("Invalid or expired token") from exc
    if payload.get("type") != "access":
        raise _unauthorized("Wrong token type")
    return payload


def get_current_user(payload: dict = Depends(get_access_payload)) -> User:
    user = user_store.get(payload["sub"])
    if not user:
        raise _unauthorized("User no longer exists")
    return user
