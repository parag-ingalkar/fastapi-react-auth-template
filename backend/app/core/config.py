"""Centralised configuration loaded from environment variables.

All runtime knobs - cookie flags, JWT lifetimes, CORS origins - are surfaced
here so that ops can flip behaviour between local dev and production purely
through environment variables, with no code changes.
"""

from __future__ import annotations

from typing import List, Literal

from pydantic import field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        case_sensitive=False,
        extra="ignore",
    )

    # Application
    app_name: str = "fastapi-react-auth-template"
    environment: Literal["development", "production"] = "development"

    # JWT
    jwt_secret: str = "change-me-to-a-long-random-string-please-32-bytes-minimum"
    jwt_algorithm: str = "HS256"
    access_token_expire_minutes: int = 15
    refresh_token_expire_days: int = 7

    # Cookies
    cookie_secure: bool = False
    cookie_samesite: Literal["lax", "strict", "none"] = "lax"
    cookie_domain: str | None = None

    # CSRF
    csrf_cookie_name: str = "csrf_token"
    csrf_header_name: str = "X-CSRF-Token"

    # Cookie names
    access_cookie_name: str = "access_token"
    refresh_cookie_name: str = "refresh_token"

    # CORS - stored as a comma-separated string to keep .env parsing simple;
    # use the `cors_origins` property for the list form.
    cors_origins_raw: str = "http://localhost:5173,http://127.0.0.1:5173"

    # Demo user (in-memory)
    demo_user_email: str = "demo@example.com"
    demo_user_password: str = "demopassword"

    @field_validator("cookie_domain", mode="before")
    @classmethod
    def _empty_to_none(cls, v):
        if v in ("", None):
            return None
        return v

    @property
    def cors_origins(self) -> List[str]:
        return [o.strip() for o in self.cors_origins_raw.split(",") if o.strip()]

    @property
    def is_production(self) -> bool:
        return self.environment == "production"


settings = Settings()
