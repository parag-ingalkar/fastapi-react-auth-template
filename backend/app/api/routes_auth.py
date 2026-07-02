"""Authentication endpoints.

Routes:

* ``POST /auth/login``    - validate credentials, issue access + refresh
                            cookies, mint CSRF cookie.
* ``POST /auth/refresh``  - rotate the refresh token (replay-detected),
                            mint a fresh access cookie + new CSRF cookie.
* ``POST /auth/logout``   - revoke current refresh family and clear cookies.
* ``GET  /auth/me``       - return the authenticated user profile.

The refresh route deliberately does NOT require CSRF (the CSRF middleware
exempts it) - the refresh cookie itself + SameSite is the binding, and the
client cannot read it from JS anyway. Every successful refresh hands the
client a NEW csrf cookie which the interceptor re-reads.
"""

from __future__ import annotations

import secrets

from fastapi import APIRouter, Depends, HTTPException, Request, Response, status

from app.api.deps import get_current_user
from app.core.config import settings
from app.core.cookies import clear_auth_cookies, set_access_cookie, set_csrf_cookie, set_refresh_cookie
from app.core.security import (
    JWTError,
    create_access_token,
    create_refresh_token,
    decode_token,
    new_family_id,
)
from app.models.schemas import LoginRequest, MessageOut, UserOut
from app.services.token_store import token_store
from app.services.user_store import User, user_store

router = APIRouter(prefix="/auth", tags=["auth"])


def _issue_session(response: Response, user_id: str, family: str | None = None) -> None:
    """Mint a fresh access + refresh + CSRF triple and set them as cookies."""
    family = family or new_family_id()
    if not token_store.is_family_revoked(family):
        token_store.register_family(family, user_id)

    access = create_access_token(user_id)
    refresh, jti = create_refresh_token(user_id, family=family)
    token_store.register_jti(jti, family=family, user_id=user_id)

    csrf = secrets.token_urlsafe(32)

    set_access_cookie(response, access)
    set_refresh_cookie(response, refresh)
    set_csrf_cookie(response, csrf)


@router.post("/login", response_model=UserOut)
def login(payload: LoginRequest, response: Response) -> UserOut:
    user = user_store.authenticate(payload.email, payload.password)
    if not user:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid email or password",
        )
    _issue_session(response, user.id)
    return UserOut(id=user.id, email=user.email, full_name=user.full_name)


@router.post("/refresh", response_model=MessageOut)
def refresh(request: Request, response: Response) -> MessageOut:
    token = request.cookies.get(settings.refresh_cookie_name)
    if not token:
        raise HTTPException(status_code=401, detail="Missing refresh token")

    try:
        claims = decode_token(token)
    except JWTError as exc:
        raise HTTPException(status_code=401, detail="Invalid refresh token") from exc

    if claims.get("type") != "refresh":
        raise HTTPException(status_code=401, detail="Wrong token type")

    jti = claims.get("jti")
    family = claims.get("family")
    user_id = claims.get("sub")
    if not (jti and family and user_id):
        raise HTTPException(status_code=401, detail="Malformed refresh token")

    record = token_store.get(jti)
    if record is None:
        # Unknown jti for a known family => almost certainly a forgery / replay.
        token_store.revoke_family(family)
        raise HTTPException(status_code=401, detail="Unknown refresh token")

    if record.revoked or token_store.is_family_revoked(family):
        raise HTTPException(status_code=401, detail="Refresh token revoked")

    if record.used:
        # REPLAY DETECTED: this jti was already rotated. Kill the family.
        token_store.revoke_family(family)
        raise HTTPException(
            status_code=401,
            detail="Refresh token replay detected; session revoked",
        )

    # Happy path: rotate.
    token_store.mark_used(jti)
    _issue_session(response, user_id, family=family)
    return MessageOut(detail="refreshed")


@router.post("/logout", response_model=MessageOut)
def logout(request: Request, response: Response) -> MessageOut:
    token = request.cookies.get(settings.refresh_cookie_name)
    if token:
        try:
            claims = decode_token(token)
            family = claims.get("family")
            if family:
                token_store.revoke_family(family)
        except JWTError:
            # Already invalid - nothing to revoke, just clear cookies.
            pass
    clear_auth_cookies(response)
    return MessageOut(detail="logged out")


@router.get("/me", response_model=UserOut)
def me(user: User = Depends(get_current_user)) -> UserOut:
    return UserOut(id=user.id, email=user.email, full_name=user.full_name)
