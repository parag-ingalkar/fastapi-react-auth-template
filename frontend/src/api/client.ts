/**
 * Fetch wrapper with automatic refresh-on-401 and CSRF echoing.
 *
 * Design notes (security-relevant):
 *
 *  - We NEVER touch the access/refresh tokens directly. They live in HttpOnly
 *    cookies the browser attaches on its own. `credentials: "include"` is
 *    required so cookies flow on every call.
 *  - The CSRF cookie is intentionally readable from JS. We copy it into the
 *    `X-CSRF-Token` header on every unsafe request (double-submit cookie).
 *    The server compares the two and rejects mismatches with 403.
 *  - When a protected request returns 401, we call `/auth/refresh` exactly
 *    once. Concurrent 401s coalesce into a single in-flight refresh promise
 *    so we never trigger a "refresh storm".
 *  - If the refresh itself fails, we DO NOT keep retrying. We propagate the
 *    error and the caller / `AuthProvider` clears local state.
 */

const SAFE_METHODS = new Set(["GET", "HEAD", "OPTIONS"]);
const CSRF_COOKIE = "csrf_token";
const CSRF_HEADER = "X-CSRF-Token";

function readCookie(name: string): string | null {
  const match = document.cookie
    .split("; ")
    .find((c) => c.startsWith(name + "="));
  return match ? decodeURIComponent(match.slice(name.length + 1)) : null;
}

function buildHeaders(method: string, init?: RequestInit): HeadersInit {
  const headers = new Headers(init?.headers);
  if (!headers.has("Content-Type") && init?.body) {
    headers.set("Content-Type", "application/json");
  }
  if (!SAFE_METHODS.has(method.toUpperCase())) {
    const csrf = readCookie(CSRF_COOKIE);
    if (csrf) headers.set(CSRF_HEADER, csrf);
  }
  return headers;
}

// Single in-flight refresh promise, shared across concurrent 401 callers.
let refreshPromise: Promise<boolean> | null = null;

async function refreshOnce(): Promise<boolean> {
  if (!refreshPromise) {
    refreshPromise = fetch("/auth/refresh", {
      method: "POST",
      credentials: "include",
      // Note: refresh itself is CSRF-exempt server-side, but it's fine to
      // echo the header if we have it.
      headers: buildHeaders("POST"),
    })
      .then((r) => r.ok)
      .catch(() => false)
      .finally(() => {
        // Allow a new refresh in the future, but only AFTER this one resolves.
        // Microtask gap is enough; clear synchronously here.
        refreshPromise = null;
      });
  }
  return refreshPromise;
}

export class AuthError extends Error {
  status: number;
  constructor(status: number, message: string) {
    super(message);
    this.status = status;
  }
}

export interface ApiOptions extends RequestInit {
  /** Skip the auto-refresh logic (used internally to avoid recursion). */
  _isRetry?: boolean;
  /** Skip refresh entirely (e.g. for /auth/login). */
  skipAuthRetry?: boolean;
}

export async function api<T = unknown>(
  path: string,
  options: ApiOptions = {},
): Promise<T> {
  const method = (options.method || "GET").toUpperCase();
  const init: RequestInit = {
    ...options,
    method,
    credentials: "include",
    headers: buildHeaders(method, options),
  };

  const response = await fetch(path, init);

  // Happy path
  if (response.ok) {
    return parseBody<T>(response);
  }

  // Auto-refresh on 401, exactly once.
  if (
    response.status === 401 &&
    !options._isRetry &&
    !options.skipAuthRetry &&
    path !== "/auth/refresh" &&
    path !== "/auth/login"
  ) {
    const refreshed = await refreshOnce();
    if (refreshed) {
      return api<T>(path, { ...options, _isRetry: true });
    }
  }

  let detail = response.statusText;
  try {
    const body = await response.json();
    if (body?.detail) detail = body.detail;
  } catch {
    /* ignore */
  }
  throw new AuthError(response.status, detail);
}

async function parseBody<T>(response: Response): Promise<T> {
  if (response.status === 204) return undefined as T;
  const ct = response.headers.get("content-type") || "";
  if (ct.includes("application/json")) {
    return (await response.json()) as T;
  }
  return (await response.text()) as unknown as T;
}
