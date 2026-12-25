import { useEffect, useState } from 'react';
import { apiFetch } from '../api/client';

interface JitRequest {
  id: string;
  requesterName: string;
  targetRole: string;
  justification: string;
  status: string;
  requestedAt: string;
  expiresAt?: string;
}

export function JitApprovalQueue({ token, roles }: { token: string; roles: string[] }) {
  const [requests, setRequests] = useState<JitRequest[]>([]);
  const [targetRole, setTargetRole] = useState('JIT_ELEVATED');
  const [justification, setJustification] = useState('');
  const [error, setError] = useState('');

  const canApprove = roles.includes('APPROVER') || roles.includes('SEC_ADMIN');

  const load = () => {
    apiFetch<JitRequest[]>('/api/v1/jit/requests', token)
      .then(setRequests)
      .catch((e) => setError(e.message));
  };

  useEffect(load, [token]);

  const submitRequest = async (e: React.FormEvent) => {
    e.preventDefault();
    setError('');
    try {
      await apiFetch('/api/v1/jit/requests', token, {
        method: 'POST',
        body: JSON.stringify({ targetRole, justification }),
      });
      setJustification('');
      load();
    } catch (err) {
      setError((err as Error).message);
    }
  };

  const decide = async (id: string, action: 'approve' | 'deny') => {
    setError('');
    try {
      await apiFetch(`/api/v1/jit/requests/${id}/${action}`, token, {
        method: 'POST',
        body: action === 'approve' ? JSON.stringify({ ttlMinutes: 15 }) : undefined,
      });
      load();
    } catch (err) {
      setError((err as Error).message);
    }
  };

  return (
    <div>
      <h2>JIT Privileged Access Queue</h2>
      {error && <div className="card" style={{ borderColor: 'var(--danger)' }}>{error}</div>}

      <div className="card">
        <h3>Request Temporary Elevation</h3>
        <form onSubmit={submitRequest} className="row">
          <select value={targetRole} onChange={(e) => setTargetRole(e.target.value)}>
            <option value="JIT_ELEVATED">JIT_ELEVATED</option>
            <option value="SEC_ADMIN">SEC_ADMIN</option>
          </select>
          <input
            style={{ flex: 1, minWidth: '240px' }}
            placeholder="Incident / ticket justification..."
            value={justification}
            onChange={(e) => setJustification(e.target.value)}
            required
          />
          <button className="btn" type="submit">Submit JIT Request</button>
        </form>
      </div>

      <div className="card">
        <div className="table-wrap">
        <table>
          <thead>
            <tr>
              <th>Requester</th>
              <th>Target Role</th>
              <th>Justification</th>
              <th>Status</th>
              <th>Expires At</th>
              <th>Actions</th>
            </tr>
          </thead>
          <tbody>
            {requests.length === 0 ? (
              <tr>
                <td colSpan={6} className="empty-state">
                  No JIT access requests found for this tenant.
                </td>
              </tr>
            ) : (
              requests.map((r) => (
              <tr key={r.id}>
                <td>{r.requesterName}</td>
                <td><code>{r.targetRole}</code></td>
                <td>{r.justification}</td>
                <td>
                  <span className={`badge ${
                    r.status === 'APPROVED' ? 'badge-green' :
                    r.status === 'PENDING' ? 'badge-warn' : 'badge-red'
                  }`}>
                    {r.status}
                  </span>
                </td>
                <td>{r.expiresAt ? new Date(r.expiresAt).toLocaleTimeString() : '-'}</td>
                <td>
                  {r.status === 'PENDING' && canApprove && (
                    <div className="row">
                      <button className="btn" onClick={() => decide(r.id, 'approve')}>Approve</button>
                      <button className="btn btn-danger" onClick={() => decide(r.id, 'deny')}>Deny</button>
                    </div>
                  )}
                </td>
              </tr>
              ))
            )}
          </tbody>
        </table>
        </div>
      </div>
    </div>
  );
}
