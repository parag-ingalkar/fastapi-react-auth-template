"""Auth flow tests.

Covers:

* login success + cookie shape
* login failure
* protected endpoint requires auth
* refresh rotation issues a new refresh jti
* refresh replay revokes the family
* logout revokes the family and clears cookies
* CSRF: state-changing requests need the X-CSRF-Token header
"""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from app.core.config import settings


def _login(client: TestClient, creds: dict) -> None:
    resp = client.post("/auth/login", json=creds)
    assert resp.status_code == 200, resp.text


def _csrf(client: TestClient) -> dict:
    return {"X-CSRF-Token": client.cookies.get(settings.csrf_cookie_name, "")}


def test_login_success_sets_cookies(client, demo_credentials):
    resp = client.post("/auth/login", json=demo_credentials)
    assert resp.status_code == 200
    body = resp.json()
    assert body["email"] == demo_credentials["email"]
    # cookies present
    assert client.cookies.get(settings.access_cookie_name)
    assert client.cookies.get(settings.refresh_cookie_name)
    assert client.cookies.get(settings.csrf_cookie_name)
    # Set-Cookie should include HttpOnly + SameSite for access cookie
    set_cookie_headers = resp.headers.get_list("set-cookie") if hasattr(resp.headers, "get_list") else [
        h for h in resp.headers.raw if h[0].decode().lower() == "set-cookie"
    ]
    raw = "\n".join(str(h) for h in set_cookie_headers).lower()
    assert "httponly" in raw
    assert "samesite" in raw


def test_login_bad_password(client, demo_credentials):
    resp = client.post("/auth/login", json={**demo_credentials, "password": "wrong"})
    assert resp.status_code == 401


def test_protected_requires_auth(client):
    resp = client.get("/api/secret")
    assert resp.status_code == 401


def test_protected_works_after_login(client, demo_credentials):
    _login(client, demo_credentials)
    resp = client.get("/api/secret")
    assert resp.status_code == 200
    assert "Hello" in resp.json()["message"]


def test_me_endpoint(client, demo_credentials):
    _login(client, demo_credentials)
    resp = client.get("/auth/me")
    assert resp.status_code == 200
    assert resp.json()["email"] == demo_credentials["email"]


def test_refresh_rotation(client, demo_credentials):
    _login(client, demo_credentials)
    first_refresh = client.cookies.get(settings.refresh_cookie_name)
    first_access = client.cookies.get(settings.access_cookie_name)

    resp = client.post("/auth/refresh")
    assert resp.status_code == 200

    second_refresh = client.cookies.get(settings.refresh_cookie_name)
    second_access = client.cookies.get(settings.access_cookie_name)

    assert second_refresh and second_refresh != first_refresh, "refresh token should rotate"
    assert second_access and second_access != first_access, "access token should rotate"


def test_refresh_replay_revokes_family(client, demo_credentials):
    _login(client, demo_credentials)
    original_refresh = client.cookies.get(settings.refresh_cookie_name)

    # First refresh succeeds and rotates the cookie.
    resp = client.post("/auth/refresh")
    assert resp.status_code == 200

    # Now replay the ORIGINAL refresh token by re-setting it as a cookie.
    client.cookies.set(settings.refresh_cookie_name, original_refresh, path="/auth")
    resp = client.post("/auth/refresh")
    assert resp.status_code == 401
    assert "replay" in resp.json()["detail"].lower()

    # And the new refresh is now also dead because the family is revoked.
    # Even logging in fresh is required to recover.
    resp = client.post("/auth/refresh")
    assert resp.status_code == 401


def test_logout_clears_cookies_and_revokes(client, demo_credentials):
    _login(client, demo_credentials)
    resp = client.post("/auth/logout", headers=_csrf(client))
    assert resp.status_code == 200
    # Subsequent refresh must fail.
    resp = client.post("/auth/refresh")
    assert resp.status_code in (401, 403)


def test_csrf_required_on_unsafe(client, demo_credentials):
    _login(client, demo_credentials)
    # logout without CSRF header must be rejected.
    resp = client.post("/auth/logout")
    assert resp.status_code == 403
    # with the header, it works.
    resp = client.post("/auth/logout", headers=_csrf(client))
    assert resp.status_code == 200


def test_login_is_csrf_exempt(client, demo_credentials):
    # No CSRF cookie/header at all — login still works (bootstrap).
    resp = client.post("/auth/login", json=demo_credentials)
    assert resp.status_code == 200


def test_refresh_with_missing_cookie(client):
    resp = client.post("/auth/refresh")
    assert resp.status_code == 401
