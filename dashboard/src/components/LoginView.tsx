import { useEffect, useState, type FormEvent } from 'react';
import { fetchAuthConfig, login } from '../api';
import type { AuthConfig, UserSession } from '../types';

interface LoginViewProps {
  onSuccess: (session: UserSession) => void;
}

export function LoginView({ onSuccess }: LoginViewProps) {
  const [authConfig, setAuthConfig] = useState<AuthConfig>({
    authMode: 'local',
    entraTenantId: '',
    entraClientId: '',
    entraApiScope: '',
  });
  const [username, setUsername] = useState('admin');
  const [password, setPassword] = useState('');
  const [error, setError] = useState<string | null>(null);
  const [submitting, setSubmitting] = useState(false);

  useEffect(() => {
    fetchAuthConfig()
      .then((cfg) => setAuthConfig(cfg))
      .catch(() => {
        // Default to local login if auth config endpoint is not reachable yet
      });
  }, []);

  async function handleLocalSubmit(event: FormEvent) {
    event.preventDefault();
    setError(null);
    setSubmitting(true);
    try {
      const session = await login(username.trim(), password);
      onSuccess(session);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to sign in.');
    } finally {
      setSubmitting(false);
    }
  }

  async function handleEntraLogin() {
    setError(null);
    setSubmitting(true);
    try {
      const { signInWithEntra } = await import('../entraAuth');
      const session = await signInWithEntra(authConfig);
      onSuccess(session);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Microsoft Entra ID sign-in failed.');
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <main className="login-shell">
      <section className="login-card" aria-labelledby="login-heading">
        <div className="brand">
          <div className="brand-mark">IS</div>
          <div>
            <div className="brand-name">IoT Sentinel</div>
            <div className="brand-sub">Home Network Security Console</div>
          </div>
        </div>

        <h1 id="login-heading">Sign in</h1>
        <p>
          {authConfig.authMode === 'entra'
            ? 'Authenticate with Microsoft Entra ID (MFA enforced) to inspect devices, risk scores, findings and alerts.'
            : 'Authenticate with your local Admin or Viewer account to inspect discovered devices, risk scores, findings and alerts.'}
        </p>

        {error && (
          <div className="error-banner" role="alert">
            {error}
          </div>
        )}

        {authConfig.authMode === 'entra' ? (
          <button
            id="entra-login-btn"
            type="button"
            className="btn btn-primary"
            style={{ width: '100%' }}
            disabled={submitting}
            onClick={() => void handleEntraLogin()}
          >
            {submitting ? 'Opening Microsoft sign-in...' : 'Sign in with Microsoft (Entra ID)'}
          </button>
        ) : (
          <>
            <form onSubmit={handleLocalSubmit}>
              <div className="form-group">
                <label htmlFor="username">Username</label>
                <input
                  id="username"
                  className="input"
                  type="text"
                  autoComplete="username"
                  value={username}
                  onChange={(e) => setUsername(e.target.value)}
                  required
                />
              </div>

              <div className="form-group">
                <label htmlFor="password">Password</label>
                <input
                  id="password"
                  className="input"
                  type="password"
                  autoComplete="current-password"
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  required
                />
              </div>

              <button
                id="login-submit"
                type="submit"
                className="btn btn-primary"
                style={{ width: '100%' }}
                disabled={submitting}
              >
                {submitting ? 'Signing in...' : 'Sign in'}
              </button>
            </form>

            <p style={{ marginTop: 16, marginBottom: 0, fontSize: 12 }}>
              Local / demo defaults: <span className="mono">admin</span> /{' '}
              <span className="mono">admin-local-dev</span> (full access) or{' '}
              <span className="mono">viewer</span> / <span className="mono">viewer-local-dev</span>{' '}
              (read-only). Override these in your git-ignored <span className="mono">.env</span>.
            </p>
          </>
        )}
      </section>
    </main>
  );
}
