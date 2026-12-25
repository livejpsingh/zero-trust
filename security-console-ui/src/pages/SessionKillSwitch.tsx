import { useEffect, useState } from 'react';
import { apiFetch } from '../api/client';

interface RevocationLog {
  id: string;
  jti: string;
  actor_sub: string;
  reason: string;
  triggered_by: string;
  revoked_at: string;
}

export function SessionKillSwitch({
  token,
  currentJti,
  roles,
}: {
  token: string;
  currentJti?: string;
  roles: string[];
}) {
  const [jti, setJti] = useState('');
  const [actorSub, setActorSub] = useState('');
  const [reason, setReason] = useState('Manual SEC_ADMIN revocation');
  const [logs, setLogs] = useState<RevocationLog[]>([]);
  const [statusMsg, setStatusMsg] = useState('');
  const [error, setError] = useState('');

  const canManageSessions = roles.includes('SEC_ADMIN');

  const load = () => {
    if (!canManageSessions) {
      setLogs([]);
      return;
    }
    setError('');
    apiFetch<RevocationLog[]>('/api/v1/sessions/revocations', token)
      .then(setLogs)
      .catch((err) => setError((err as Error).message));
  };

  useEffect(load, [token, canManageSessions]);

  const triggerRevoke = async (e: React.FormEvent) => {
    e.preventDefault();
    setStatusMsg('');
    setError('');
    try {
      await apiFetch('/api/v1/sessions/revoke', token, {
        method: 'POST',
        body: JSON.stringify({ jti, actorSub, reason, ttlSeconds: 3600 }),
      });
      setStatusMsg(`Revoked JTI ${jti} globally in Redis.`);
      setJti('');
      load();
    } catch (err) {
      setError((err as Error).message);
    }
  };

  return (
    <div>
      <h2>Global Session Kill Switch (Redis)</h2>
      {currentJti && (
        <p style={{ color: 'var(--muted)' }}>
          Your current session JTI: <code>{currentJti}</code>
        </p>
      )}

      {!canManageSessions && (
        <div className="card alert-warn">
          Requires <code>SEC_ADMIN</code> role to revoke sessions or view revocation history.
        </div>
      )}

      {error && (
        <div className="card alert-error">
          <strong>Error: </strong>{error}
        </div>
      )}

      {statusMsg && <div className="card" style={{ borderColor: 'var(--success)' }}>{statusMsg}</div>}

      {canManageSessions && (
        <>
          <div className="card">
            <h3>Revoke Active JWT Immediately</h3>
            <form onSubmit={triggerRevoke} className="row">
              <input
                style={{ flex: '1 1 200px' }}
                placeholder="Target JTI (UUID)"
                value={jti}
                onChange={(e) => setJti(e.target.value)}
                required
              />
              <input
                style={{ flex: '1 1 160px' }}
                placeholder="Target Actor Sub"
                value={actorSub}
                onChange={(e) => setActorSub(e.target.value)}
                required
              />
              <input
                style={{ flex: '2 1 220px' }}
                placeholder="Reason"
                value={reason}
                onChange={(e) => setReason(e.target.value)}
                required
              />
              <button className="btn btn-danger" type="submit">Kill Session</button>
            </form>
          </div>

          <div className="card">
            <h3>Recent Revocations</h3>
            <div className="table-wrap">
              <table>
                <thead>
                  <tr>
                    <th>JTI</th>
                    <th>Actor</th>
                    <th>Reason</th>
                    <th>Triggered By</th>
                    <th>Revoked At</th>
                  </tr>
                </thead>
                <tbody>
                  {logs.length === 0 ? (
                    <tr>
                      <td colSpan={5} className="empty-state">
                        No session revocations recorded for this tenant.
                      </td>
                    </tr>
                  ) : (
                    logs.map((l) => (
                      <tr key={l.id}>
                        <td><code>{l.jti}</code></td>
                        <td>{l.actor_sub}</td>
                        <td>{l.reason}</td>
                        <td>{l.triggered_by}</td>
                        <td>{new Date(l.revoked_at).toLocaleTimeString()}</td>
                      </tr>
                    ))
                  )}
                </tbody>
              </table>
            </div>
          </div>
        </>
      )}
    </div>
  );
}
