# FastAPI + React Auth Template

A small, opinionated, **security-first** starter that demonstrates the complete
cookie-based JWT authentication flow:

- short-lived access tokens in **HttpOnly** cookies
- longer-lived refresh tokens in **HttpOnly**, **path-scoped** cookies
- **refresh-token rotation** with token-family / `jti` tracking and **replay
  detection** that revokes the entire family on misuse
- middleware-based access-token parsing plus a reusable FastAPI dependency for
  protected routes
- **double-submit CSRF cookie** for state-changing requests
- a React frontend with a fetch interceptor that **automatically calls
  `/auth/refresh` once on 401** and retries the original request, coalescing
  concurrent refreshes so there is no "refresh storm"
- protected route gating and an in-memory user-state hook
- environment-driven cookie flags so local dev (`http://localhost`) and
  production (`https://`) only differ by `.env`

> No tokens ever touch `localStorage`, `sessionStorage`, or JS-readable cookies.
> The only cookie the JS can read is the **CSRF** token, by design.

---

## Project layout

```
fastapi-react-auth-template/
├── backend/
│   ├── app/
│   │   ├── api/
│   │   │   ├── deps.py              # `get_current_user` dependency
│   │   │   ├── middleware.py        # AuthContext + CSRF middleware
│   │   │   ├── routes_auth.py       # /auth/login, /auth/refresh, /auth/logout, /auth/me
│   │   │   └── routes_protected.py  # /api/secret (sample protected route)
│   │   ├── core/
│   │   │   ├── config.py            # pydantic-settings, env-driven
│   │   │   ├── cookies.py           # cookie shape helpers
│   │   │   └── security.py          # JWT + bcrypt helpers
│   │   ├── models/schemas.py        # request/response models
│   │   ├── services/
│   │   │   ├── token_store.py       # in-memory refresh/jti/family store
│   │   │   └── user_store.py        # in-memory user store
│   │   └── main.py                  # FastAPI factory
│   ├── tests/test_auth.py           # pytest suite (login, protected, rotation, replay, CSRF)
│   ├── requirements.txt
│   └── .env.example
├── frontend/
│   ├── src/
│   │   ├── api/
│   │   │   ├── client.ts            # fetch wrapper: credentials + CSRF + refresh-on-401
│   │   │   └── auth.ts              # typed auth API
│   │   ├── components/ProtectedRoute.tsx
│   │   ├── context/AuthContext.tsx  # in-memory user state
│   │   ├── pages/LoginPage.tsx
│   │   ├── pages/DashboardPage.tsx
│   │   ├── App.tsx                  # routes
│   │   ├── main.tsx
│   │   └── styles.css
│   ├── index.html
│   ├── package.json
│   ├── tsconfig.json
│   ├── vite.config.ts               # dev proxy: /auth & /api → backend
│   └── .env.example
└── README.md
```

---

## Quick start

### 1. Backend

```bash
cd backend
python -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env
uvicorn app.main:app --reload --port 8000
```

Runs at `http://localhost:8000`.

Run the test suite:

```bash
pytest -v
```

### 2. Frontend

```bash
cd frontend
npm install
cp .env.example .env.local      # optional; only sets the backend URL the proxy targets
npm run dev
```

Opens at `http://localhost:5173`. The Vite dev server proxies `/auth/*` and
`/api/*` to the FastAPI backend so the browser sees a single origin — that's
why cookies "just work" in dev without any cross-site dance.

Demo credentials are pre-filled in the login form:

| Email              | Password       |
| ------------------ | -------------- |
| `demo@example.com` | `demopassword` |

---

## Architecture overview

### Token shapes

| Token   | Lifetime         | Cookie name     | Path     | Claims                              |
| ------- | ---------------- | --------------- | -------- | ----------------------------------- |
| access  | 15 min (default) | `access_token`  | `/`      | `sub, type=access, jti, iat, exp`   |
| refresh | 7 days (default) | `refresh_token` | `/auth`  | `sub, type=refresh, family, jti, iat, exp` |
| CSRF    | mirrors refresh  | `csrf_token`    | `/`      | (opaque random string)              |

All cookies are `HttpOnly` **except** `csrf_token`, which the JS must read to
echo back as `X-CSRF-Token` (double-submit pattern).

### Request flow

```
Browser                              FastAPI
  │  POST /auth/login                  │
  │ ───────────────────────────────►   │  validate creds
  │                                    │  mint access + refresh + csrf
  │ ◄─── Set-Cookie x3 ─────────────   │
  │                                    │
  │  GET /api/secret                   │
  │  Cookie: access_token=…            │
  │ ───────────────────────────────►   │  middleware decodes JWT,
  │                                    │  dependency loads user
  │ ◄─── 200 OK ───────────────────    │
  │                                    │
  │  (access expires)                  │
  │  GET /api/secret  → 401            │
  │                                    │
  │  POST /auth/refresh                │
  │  Cookie: refresh_token=…           │  validate jti is in family
  │ ───────────────────────────────►   │  AND not used AND not revoked
  │                                    │  mark old jti used, issue new
  │ ◄─── Set-Cookie x3 (rotated) ──    │
  │                                    │
  │  GET /api/secret (retry once)      │
  │ ───────────────────────────────►   │
  │ ◄─── 200 OK ───────────────────    │
```

### Refresh-token rotation & replay detection

Each successful login starts a **family** (one UUID per login). Every refresh
in that family creates a new `jti`. When a refresh succeeds, the old jti is
marked `used`. If a `used` jti is ever presented again — meaning the cookie
leaked somewhere — the **entire family is revoked**: all live jtis in the
lineage are killed, the legitimate user is forced to re-authenticate, and the
attacker is locked out. This is the OWASP-recommended pattern for cookie-bound
refresh tokens.

In-memory storage is suitable for the template; for production swap
`app/services/token_store.py` for a Redis or DB-backed implementation that
preserves state across processes (see "Extension points" below).

### Middleware vs dependency

We use both:

- **`AuthContextMiddleware`** decodes the access cookie once per request and
  attaches the claims to `request.state` (or leaves them `None`). It never
  raises — it just enriches the request.
- **`get_current_user` dependency** is what individual routes opt into. It
  reads `request.state.access_claims` if the middleware populated them, falls
  back to decoding the cookie itself otherwise, and raises 401 if the user
  isn't authenticated.

Why both? Middleware makes claims uniformly available for logging/audit
without per-route boilerplate; the dependency keeps the gate explicit at the
route definition, so a glance at the signature tells you the route is
protected.

### CSRF (double-submit cookie)

`CSRFMiddleware` enforces the pattern on every non-safe method
(POST/PUT/PATCH/DELETE) except `/auth/login` and `/auth/refresh`:

- `/auth/login` has no CSRF cookie yet — it bootstraps it.
- `/auth/refresh` is exempt because the refresh cookie itself is the
  authentication, and every successful refresh hands out a fresh CSRF cookie
  the client picks up.

Everything else must have a `csrf_token` cookie AND an `X-CSRF-Token` header
whose values match (`secrets.compare_digest`). The React fetch wrapper reads
the cookie and copies it into the header automatically.

If you only have a same-site frontend and use `SameSite=Lax`, modern browsers
already block cross-site POSTs from carrying cookies — CSRF risk is
substantially reduced. The double-submit token is defence in depth and is
strictly necessary for **`SameSite=None`** cross-site deployments.

---

## Cookie flags: local dev vs production

The flags below are set via env vars in `backend/.env`. See `app/core/cookies.py`
for the exact `Set-Cookie` plumbing.

| Scenario | `COOKIE_SECURE` | `COOKIE_SAMESITE` | `COOKIE_DOMAIN` | Notes |
| --- | --- | --- | --- | --- |
| Local dev (`http://localhost`) | `false` | `lax` | (empty) | Default in `.env.example`. |
| Prod, same registrable domain (e.g. `app.example.com` calling `api.example.com`) | `true` | `lax` | `.example.com` (only if sharing) | Strongly preferred. |
| Prod, different sites (e.g. frontend at `app.com`, API at `api.io`) | `true` | `none` | (empty) | `SameSite=None` REQUIRES `Secure`. Implement the CSRF token. |
| High-trust, no cross-site flows at all | `true` | `strict` | — | Strictest; can break OAuth-style redirects back to your app. |

Rules of thumb:

- **Always `Secure` in production.** Browsers silently reject `Secure` cookies
  on `http://`, which is why dev uses `false`.
- **Prefer `SameSite=Lax`.** It blocks CSRF for the common cases automatically
  and still lets users follow top-level links into your app.
- **Use `SameSite=None` only with Secure + your CSRF token.** Some browsers
  also require partitioned cookies (CHIPS) for embedded contexts.
- **`HttpOnly` is non-negotiable** for tokens. The CSRF cookie is the only
  exception because it must be JS-readable.
- **Refresh cookie is `Path=/auth`.** That ensures it never gets sent to your
  API routes (where it could leak via logging or a vulnerable endpoint) and is
  presented only to the refresh/logout endpoints.

---

## Threat-model notes

| Threat | Mitigation in this template |
| --- | --- |
| **XSS exfiltrating tokens** | Tokens live in HttpOnly cookies. JS cannot read them. |
| **CSRF via cookie auto-attach** | `SameSite=Lax` + double-submit CSRF token for unsafe methods. |
| **Stolen refresh cookie used in parallel by attacker** | Rotation marks each jti `used` on success. A second use of a `used` jti triggers family revocation — both attacker and victim are kicked out. |
| **Long-lived sessions** | Access tokens are short-lived (minutes). Refresh tokens rotate on every use. |
| **Token replay after logout** | Logout revokes the active family; the refresh cookie is cleared and the server-side family record is marked revoked. |
| **Brute-force login** | NOT in scope of this template — add rate limiting (e.g. `slowapi`) and account lockouts. |
| **Direct cookie tampering** | All tokens are signed JWTs. Tampering invalidates the signature. |
| **JWT secret leakage** | `JWT_SECRET` must be a 32+ byte random value loaded from a secret manager in production, NOT committed. |
| **CSRF header bypass by sub-domain takeover** | Don't set `COOKIE_DOMAIN` unless you control every subdomain. |
| **Replay across deployments after secret rotation** | Rotating `JWT_SECRET` invalidates all live tokens. Plan for forced re-login. |

What this template intentionally does NOT cover (extend as needed):

- password reset / email verification flows
- account lockout & rate limiting
- audit logging / SIEM integration
- multi-factor authentication
- OAuth / OIDC federation
- key rotation with multiple signing keys (kid header)
- distributed deployments — see "Extension points"

---

## Extension points

### Replace the in-memory user store

`app/services/user_store.py` is the only place that knows what a user looks
like. Implement the same surface (`get`, `get_by_email`, `authenticate`,
`create`) against your DB of choice (SQLAlchemy + Postgres, Tortoise, etc.)
and the rest of the app picks it up.

### Replace the in-memory token store with Redis

The interface in `app/services/token_store.py` maps cleanly onto Redis:

- `register_family` → `SET family:<id> {user_id} EX <refresh_ttl>`
- `register_jti` → `SET jti:<id> {family,user_id} EX <refresh_ttl>` plus
  `SADD family:<id>:jtis <jti>`
- `mark_used` → `SET jti:<id>:used 1`
- `revoke_family` → `SET family:<id>:revoked 1` and walk the set to mark each
  jti revoked

Use `aioredis`/`redis-py` and add lock semantics if you scale beyond one
process.

### Move login to OAuth/OIDC

Replace `routes_auth.py:login` with an OAuth callback handler that, on
successful upstream verification, mints the same access + refresh + CSRF
triple via `_issue_session`. The frontend doesn't need to change.

### Replace the dev proxy with a real domain

In production, host the frontend and the API on the **same registrable
domain** (e.g. `app.example.com` and `api.example.com`) so you can keep
`SameSite=Lax` and set `COOKIE_DOMAIN=.example.com`. Avoid full cross-site
deployments unless you really need them.

---

## Running the tests

The backend includes 11 pytest cases covering:

- successful login + cookie shape (HttpOnly, SameSite present)
- bad-password rejection
- protected endpoint requires auth
- `/auth/me` returns the authenticated user
- refresh rotates both tokens
- **replay of a used refresh jti revokes the family** and locks the user out
- logout revokes the family and clears cookies
- CSRF middleware rejects unsafe requests without the header
- login and refresh remain CSRF-exempt for bootstrap
- refresh without a cookie returns 401

```bash
cd backend
.venv/bin/pytest -v
```

Expected: `11 passed`.

---

## Production deployment checklist

- [ ] `ENVIRONMENT=production`
- [ ] `JWT_SECRET` is 32+ bytes of cryptographic randomness, loaded from a secret manager
- [ ] `COOKIE_SECURE=true`
- [ ] `COOKIE_SAMESITE` is `lax` (default) or `none` only with the CSRF token enforced
- [ ] `COOKIE_DOMAIN` set ONLY if you need cross-subdomain sharing and you own every subdomain
- [ ] `CORS_ORIGINS_RAW` lists ONLY your real frontend origins (no `*`)
- [ ] Frontend served over HTTPS, ideally same registrable domain as the API
- [ ] Token store moved off the in-memory implementation
- [ ] Add rate limiting on `/auth/login` and `/auth/refresh`
- [ ] Add structured logging for auth events (login, refresh, family revoke)
