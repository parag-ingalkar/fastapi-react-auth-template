import { useCallback, useEffect, useState } from "react";
import { authApi } from "../api/auth";
import { useAuth } from "../context/AuthContext";

export function DashboardPage() {
  const { user, logout } = useAuth();
  const [secret, setSecret] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);

  const fetchSecret = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const data = await authApi.getSecret();
      setSecret(`${data.message}  (served at ${data.served_at})`);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Request failed");
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    fetchSecret();
  }, [fetchSecret]);

  return (
    <div className="page">
      <header className="page-header">
        <div>
          <h1>Dashboard</h1>
          <p className="muted">Signed in as {user?.email}</p>
        </div>
        <button onClick={logout}>Log out</button>
      </header>

      <section className="card">
        <h2>Protected resource</h2>
        <p className="muted">
          The button below calls <code>GET /api/secret</code>. If your access
          token has expired, the API client interceptor will silently call
          <code> /auth/refresh </code>and retry — no user-visible 401.
        </p>
        {loading && <div className="muted">Loading…</div>}
        {error && <div className="error">{error}</div>}
        {secret && <pre className="secret">{secret}</pre>}
        <button onClick={fetchSecret} disabled={loading}>
          Re-fetch
        </button>
      </section>

      <section className="card">
        <h2>What just happened?</h2>
        <ol>
          <li>Your browser sent the <code>access_token</code> cookie automatically.</li>
          <li>The server validated the JWT via the auth dependency.</li>
          <li>State-changing requests echoed the <code>csrf_token</code> cookie back as <code>X-CSRF-Token</code>.</li>
          <li>On a 401, the client called <code>/auth/refresh</code> exactly once and retried.</li>
        </ol>
      </section>
    </div>
  );
}
