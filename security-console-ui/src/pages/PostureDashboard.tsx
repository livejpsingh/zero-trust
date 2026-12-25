import { useEffect, useState } from 'react';
import { apiFetch } from '../api/client';

interface CbomAsset {
  name: string;
  'bom-ref': string;
  cryptoProperties: {
    algorithmProperties: {
      primitive: string;
      parameterSetIdentifier: string;
      nistQuantumSecurityLevel: number;
    };
  };
  properties?: Array<{ name: string; value: string }>;
}

interface CbomDocument {
  specVersion: string;
  components: CbomAsset[];
}

export function PostureDashboard({ token, tenantId }: { token: string; tenantId: string }) {
  const [jitCount, setJitCount] = useState(0);
  const [revocationCount, setRevocationCount] = useState(0);
  const [auditCount, setAuditCount] = useState(0);
  const [cbom, setCbom] = useState<CbomDocument | null>(null);

  useEffect(() => {
    apiFetch<unknown[]>('/api/v1/jit/requests', token).then((d) => setJitCount(d.length)).catch(() => {});
    apiFetch<unknown[]>('/api/v1/sessions/revocations', token).then((d) => setRevocationCount(d.length)).catch(() => {});
    apiFetch<unknown[]>('/api/v1/audit/events', token).then((d) => setAuditCount(d.length)).catch(() => {});
    fetch('/cbom.json').then((r) => r.json()).then(setCbom).catch(() => {});
  }, [token]);

  const quantumSafeCount =
    cbom?.components.filter((c) =>
      c.properties?.some((p) => p.name === 'status' && p.value === 'QUANTUM_SAFE')
    ).length ?? 0;
  const totalAssets = cbom?.components.length ?? 0;

  return (
    <div>
      <h2>Zero Trust Posture Dashboard</h2>
      <div className="grid">
        <div className="card">
          <h3>Active Tenant</h3>
          <div className="metric">{tenantId}</div>
          <span className="badge badge-green">RLS Enforced</span>
        </div>
        <div className="card">
          <h3>JIT Access Requests</h3>
          <div className="metric">{jitCount}</div>
          <span className="badge badge-blue">Zero Standing Privilege</span>
        </div>
        <div className="card">
          <h3>Revoked Sessions (Kill Switch)</h3>
          <div className="metric">{revocationCount}</div>
          <span className="badge badge-red">Redis Instant Block</span>
        </div>
        <div className="card">
          <h3>Audit Trail Events</h3>
          <div className="metric">{auditCount}</div>
          <span className="badge badge-green">HKDF + ML-DSA-87</span>
        </div>
      </div>

      <div className="card">
        <div className="row" style={{ justifyContent: 'space-between', marginBottom: '0.75rem' }}>
          <h3 style={{ margin: 0 }}>Post-Quantum Cryptography (PQC) Readiness — CycloneDX CBOM</h3>
          <span className="badge badge-green">
            {quantumSafeCount}/{totalAssets} Quantum-Safe Assets
          </span>
        </div>
        <div className="table-wrap">
        <table>
          <thead>
            <tr>
              <th>Cryptographic Asset</th>
              <th>Algorithm</th>
              <th>NIST Level</th>
              <th>Service(s)</th>
              <th>Status</th>
            </tr>
          </thead>
          <tbody>
            {cbom?.components.map((asset) => {
              const status =
                asset.properties?.find((p) => p.name === 'status')?.value ?? 'UNKNOWN';
              const service =
                asset.properties?.find((p) => p.name === 'service')?.value ?? '-';
              const isSafe = status === 'QUANTUM_SAFE';
              return (
                <tr key={asset['bom-ref']}>
                  <td>{asset.name}</td>
                  <td><code>{asset.cryptoProperties.algorithmProperties.parameterSetIdentifier}</code></td>
                  <td>Level {asset.cryptoProperties.algorithmProperties.nistQuantumSecurityLevel}</td>
                  <td>{service}</td>
                  <td>
                    <span className={`badge ${isSafe ? 'badge-green' : 'badge-warn'}`}>
                      {status}
                    </span>
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
        </div>
      </div>
    </div>
  );
}
