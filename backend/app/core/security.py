"""Password hashing and JWT helpers.

We use two distinct JWT shapes:

* **access tokens** - short-lived (minutes), sent on every protected request.
  Carry `sub` (user id) and `type=access`.
* **refresh tokens** - longer-lived (days), used only by `/auth/refresh`.
  Carry `sub`, `type=refresh`, `jti` (unique id), and `family` (rotation lineage).

Refresh rotation: each `/auth/refresh` issues a NEW access AND a NEW refresh
token. The old refresh jti is marked used. If a used jti is presented again,
the whole family is revoked (replay detection).
"""

from __future__ import annotations

import uuid
from datetime import datetime, timedelta, timezone
from typing import Any

from jose import JWTError, jwt
from passlib.context import CryptContext

from app.core.config import settings

pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")


def hash_password(password: str) -> str:
    return pwd_context.hash(password)


def verify_password(plain: str, hashed: str) -> bool:
    return pwd_context.verify(plain, hashed)


def _now() -> datetime:
    return datetime.now(timezone.utc)


def create_access_token(sub: str, extra: dict[str, Any] | None = None) -> str:
    payload: dict[str, Any] = {
        "sub": sub,
        "type": "access",
        "jti": str(uuid.uuid4()),
        "iat": _now(),
        "exp": _now() + timedelta(minutes=settings.access_token_expire_minutes),
    }
    if extra:
        payload.update(extra)
    return jwt.encode(payload, settings.jwt_secret, algorithm=settings.jwt_algorithm)


def create_refresh_token(sub: str, family: str, jti: str | None = None) -> tuple[str, str]:
    """Return ``(token, jti)``."""
    jti = jti or str(uuid.uuid4())
    payload = {
        "sub": sub,
        "type": "refresh",
        "family": family,
        "jti": jti,
        "iat": _now(),
        "exp": _now() + timedelta(days=settings.refresh_token_expire_days),
    }
    token = jwt.encode(payload, settings.jwt_secret, algorithm=settings.jwt_algorithm)
    return token, jti


def decode_token(token: str) -> dict[str, Any]:
    """Decode a JWT, raising :class:`jose.JWTError` on failure."""
    return jwt.decode(token, settings.jwt_secret, algorithms=[settings.jwt_algorithm])


def new_family_id() -> str:
    return str(uuid.uuid4())


__all__ = [
    "JWTError",
    "create_access_token",
    "create_refresh_token",
    "decode_token",
    "hash_password",
    "new_family_id",
    "verify_password",
]
