"""Helpers that centralise cookie behaviour.

Everything about a cookie lives here so that flipping environment variables
in `.env` is enough to swap from dev (Lax + non-Secure) to prod
(Lax/None + Secure) without touching the route code.
"""

from __future__ import annotations

from datetime import timedelta

from fastapi import Response

from app.core.config import settings


def _max_age_access() -> int:
    return settings.access_token_expire_minutes * 60


def _max_age_refresh() -> int:
    return int(timedelta(days=settings.refresh_token_expire_days).total_seconds())


def set_access_cookie(response: Response, token: str) -> None:
    response.set_cookie(
        key=settings.access_cookie_name,
        value=token,
        max_age=_max_age_access(),
        httponly=True,
        secure=settings.cookie_secure,
        samesite=settings.cookie_samesite,
        domain=settings.cookie_domain,
        path="/",
    )


def set_refresh_cookie(response: Response, token: str) -> None:
    # Refresh cookie is scoped to /auth so it's never sent to other endpoints.
    response.set_cookie(
        key=settings.refresh_cookie_name,
        value=token,
        max_age=_max_age_refresh(),
        httponly=True,
        secure=settings.cookie_secure,
        samesite=settings.cookie_samesite,
        domain=settings.cookie_domain,
        path="/auth",
    )


def set_csrf_cookie(response: Response, token: str) -> None:
    """CSRF cookie is intentionally NOT HttpOnly: the JS interceptor reads it
    and echoes it back as the ``X-CSRF-Token`` header (double-submit pattern).
    """
    response.set_cookie(
        key=settings.csrf_cookie_name,
        value=token,
        max_age=_max_age_refresh(),
        httponly=False,
        secure=settings.cookie_secure,
        samesite=settings.cookie_samesite,
        domain=settings.cookie_domain,
        path="/",
    )


def clear_auth_cookies(response: Response) -> None:
    for name, path in (
        (settings.access_cookie_name, "/"),
        (settings.refresh_cookie_name, "/auth"),
        (settings.csrf_cookie_name, "/"),
    ):
        response.delete_cookie(
            key=name,
            path=path,
            domain=settings.cookie_domain,
            httponly=False,
            secure=settings.cookie_secure,
            samesite=settings.cookie_samesite,
        )
