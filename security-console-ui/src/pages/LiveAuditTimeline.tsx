import { useEffect, useState } from 'react';
import { apiFetch } from '../api/client';

interface AuditRow {
  id: string;
  sequence_num: number;
  event_type: string;
  actor_sub: string;
  jti: string;
  source_service: string;
  event_timestamp: string;
  prev_hash: string;
  current_hash: string;
  sig_alg?: string;
}

interface VerifyResult {
  valid: boolean;
  tenantId: string;
  verifiedCount: number;
  failedEventId?: string;
}

export function LiveAuditTimeline({ token, roles }: { token: string; roles: string[] }) {
  const [events, setEvents] = useState<AuditRow[]>([]);
  const [verifyResult, setVerifyResult] = useState<VerifyResult | null>(null);
  const [error, setError] = useState('');

  const canViewAudit = roles.includes('AUDITOR') || roles.includes('SEC_ADMIN');

  const load = () => {
    if (!canViewAudit) {
      setEvents([]);
      return;
    }
    setError('');
    apiFetch<AuditRow[]>('/api/v1/audit/events', token)
      .then(setEvents)
      .catch((err) => setError((err as Error).message));
  };

  useEffect(load, [token, canViewAudit]);

  const verifyChain = async () => {
    setError('');
    setVerifyResult(null);
    try {
      const res = await apiFetch<VerifyResult>('/api/v1/audit/verify', token);
      setVerifyResult(res);
    } catch (err) {
      setError((err as Error).message);
    }
  };

  return (
    <div>
      <div className="row" style={{ justifyContent: 'space-between', marginBottom: '1rem' }}>
        <h2 style={{ margin: 0 }}>Live Tamper-Evident Audit Timeline</h2>
        {canViewAudit && (
          <div className="row">
            <button className="btn btn-secondary" onClick={load}>Refresh</button>
            <button className="btn" onClick={verifyChain}>Verify Hash Chain &amp; ML-DSA-87</button>
          </div>
        )}
      </div>

      {!canViewAudit && (
        <div className="card alert-warn">
          Requires <code>AUDITOR</code> or <code>SEC_ADMIN</code> role to view and verify the audit trail.
        </div>
      )}

      {error && (
        <div className="card alert-error">
          <strong>Error: </strong>{error}
        </div>
      )}

      {verifyResult && (
        <div className="card" style={{ borderColor: verifyResult.valid ? 'var(--success)' : 'var(--danger)' }}>
          <strong>Chain Verification: </strong>
          {verifyResult.valid
            ? `VALID (${verifyResult.verifiedCount} records verified with HKDF + HMAC-SHA512 + ML-DSA-87)`
            : `FAILED at event ${verifyResult.failedEventId}`}
        </div>
      )}

      {canViewAudit && (
        <div className="card">
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Seq</th>
                  <th>Event Type</th>
                  <th>Actor</th>
                  <th>Source</th>
                  <th>Sig Alg</th>
                  <th>Current Hash (HMAC-SHA512)</th>
                  <th>Timestamp</th>
                </tr>
              </thead>
              <tbody>
                {events.length === 0 ? (
                  <tr>
                    <td colSpan={7} className="empty-state">
                      No audit events recorded for this tenant yet.
                    </td>
                  </tr>
                ) : (
                  events.map((e) => (
                    <tr key={e.id}>
                      <td>#{e.sequence_num}</td>
                      <td><span className="badge badge-blue">{e.event_type}</span></td>
                      <td>{e.actor_sub}</td>
                      <td>{e.source_service}</td>
                      <td><code>{e.sig_alg ?? 'ML-DSA-87'}</code></td>
                      <td><code>{e.current_hash.slice(0, 16)}...</code></td>
                      <td>{new Date(e.event_timestamp).toLocaleTimeString()}</td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>
        </div>
      )}
    </div>
  );
}
