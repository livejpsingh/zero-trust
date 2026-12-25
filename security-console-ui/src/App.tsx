import { useEffect, useRef, useState } from 'react';
import { User } from 'oidc-client-ts';
import { userManager } from './auth/oidcConfig';
import { PostureDashboard } from './pages/PostureDashboard';
import { JitApprovalQueue } from './pages/JitApprovalQueue';
import { LiveAuditTimeline } from './pages/LiveAuditTimeline';
import { SessionKillSwitch } from './pages/SessionKillSwitch';

type Tab = 'posture' | 'jit' | 'audit' | 'killswitch';

function parseJwtClaims(token?: string): Record<string, unknown> {
  if (!token) return {};
  try {
    const payload = token.split('.')[1];
    return JSON.parse(atob(payload.replace(/-/g, '+').replace(/_/g, '/')));
  } catch {
    return {};
  }
}

export function App() {
  const [user, setUser] = useState<User | null>(null);
  const [tab, setTab] = useState<Tab>('posture');
  const [loading, setLoading] = useState(true);
  const authInitStarted = useRef(false);

  useEffect(() => {
    if (authInitStarted.current) return;
    authInitStarted.current = true;
    const initAuth = async () => {
      try {
        if (window.location.search.includes('code=')) {
          const signedInUser = await userManager.signinRedirectCallback();
          window.history.replaceState({}, document.title, '/');
          setUser(signedInUser);
        } else {
          const existing = await userManager.getUser();
          setUser(existing);
        }
      } finally {
        setLoading(false);
      }
    };
    initAuth();
  }, []);

  if (loading) {
    return <div className="main">Loading ZeroTrust Security Console...</div>;
  }

  if (!user || user.expired) {
    return (
      <div className="main" style={{ maxWidth: '480px', margin: '12vh auto', textAlign: 'center' }}>
        <div className="card">
          <h2>ZeroTrust-AI Security Console</h2>
          <p style={{ color: 'var(--muted)' }}>
            Authenticate via Keycloak OIDC (Realm: <code>zerotrust</code>)
          </p>
          <button className="btn" onClick={() => userManager.signinRedirect()}>
            Sign in with Keycloak
          </button>
        </div>
      </div>
    );
  }

  const token = user.access_token;
  const claims = parseJwtClaims(token);
  const tenantId = (claims.tenant_id as string) || 'tenant-alpha';
  const roles = (claims.roles as string[]) || [];
  const currentJti = claims.jti as string | undefined;

  return (
    <div className="layout">
      <aside className="sidebar">
        <div className="brand">ZeroTrust-AI Control</div>
        <button className={`nav-btn ${tab === 'posture' ? 'active' : ''}`} onClick={() => setTab('posture')}>
          Posture Dashboard
        </button>
        <button className={`nav-btn ${tab === 'jit' ? 'active' : ''}`} onClick={() => setTab('jit')}>
          JIT Approval Queue
        </button>
        <button className={`nav-btn ${tab === 'audit' ? 'active' : ''}`} onClick={() => setTab('audit')}>
          Live Audit Timeline
        </button>
        <button className={`nav-btn ${tab === 'killswitch' ? 'active' : ''}`} onClick={() => setTab('killswitch')}>
          Session Kill Switch
        </button>
      </aside>

      <main className="main">
        <header className="topbar">
          <div>
            <strong>{user.profile.preferred_username ?? user.profile.sub}</strong>
            <span style={{ marginLeft: '0.75rem' }} className="badge badge-blue">{tenantId}</span>
            {roles.map((r) => (
              <span key={r} style={{ marginLeft: '0.4rem' }} className="badge badge-green">{r}</span>
            ))}
          </div>
          <button className="btn btn-secondary" onClick={() => userManager.signoutRedirect()}>
            Sign Out
          </button>
        </header>

        {tab === 'posture' && <PostureDashboard token={token} tenantId={tenantId} />}
        {tab === 'jit' && <JitApprovalQueue token={token} roles={roles} />}
        {tab === 'audit' && <LiveAuditTimeline token={token} roles={roles} />}
        {tab === 'killswitch' && <SessionKillSwitch token={token} currentJti={currentJti} roles={roles} />}
      </main>
    </div>
  );
}
