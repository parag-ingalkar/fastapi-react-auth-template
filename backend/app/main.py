"""FastAPI application entry point."""

from __future__ import annotations

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.api.middleware import AuthContextMiddleware, CSRFMiddleware
from app.api.routes_auth import router as auth_router
from app.api.routes_protected import router as protected_router
from app.core.config import settings


def create_app() -> FastAPI:
    app = FastAPI(title=settings.app_name)

    # CORS - must be added LAST so it runs FIRST (Starlette middleware is LIFO).
    # We allow credentials so cookies flow on cross-origin requests; this means
    # we cannot use the "*" origin wildcard.
    # Order: dispatch runs in REVERSE add order -> CORS, then CSRF, then Auth.
    app.add_middleware(AuthContextMiddleware)
    app.add_middleware(
        CSRFMiddleware,
        exempt_paths=("/auth/login", "/auth/refresh"),
    )
    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.cors_origins,
        allow_credentials=True,
        allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
        allow_headers=["Content-Type", settings.csrf_header_name],
    )

    app.include_router(auth_router)
    app.include_router(protected_router)

    @app.get("/health", tags=["meta"])
    def health() -> dict:
        return {"status": "ok", "environment": settings.environment}

    return app


app = create_app()
