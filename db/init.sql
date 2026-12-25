-- ZeroTrust-AI Access & Audit Control Plane
-- PostgreSQL Schema & Row-Level Security (RLS) Initialization

CREATE EXTENSION IF NOT EXISTS "pgcrypto";
CREATE EXTENSION IF NOT EXISTS "vector";

-- Dedicated non-superuser application role (superusers bypass RLS by default)
DO $$
BEGIN
    IF NOT EXISTS (SELECT FROM pg_catalog.pg_roles WHERE rolname = 'zerotrust_app') THEN
        CREATE ROLE zerotrust_app WITH LOGIN PASSWORD 'zerotrust_app_pass';
    END IF;
END
$$;

-- Create a separate database for Keycloak if needed (optional, keeps concerns isolated)
-- Note: init.sql runs in the default POSTGRES_DB (zerotrust)

-- ---------------------------------------------------------------------------
-- 1. JIT Privileged Access Requests
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS jit_requests (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id       VARCHAR(64) NOT NULL,
    requester_sub   VARCHAR(128) NOT NULL,
    requester_name  VARCHAR(128) NOT NULL,
    target_role     VARCHAR(64) NOT NULL,
    justification   TEXT NOT NULL,
    status          VARCHAR(32) NOT NULL CHECK (status IN ('PENDING', 'APPROVED', 'DENIED', 'EXPIRED', 'REVOKED')),
    approver_sub    VARCHAR(128),
    requested_at    TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    decided_at      TIMESTAMPTZ,
    expires_at      TIMESTAMPTZ
);

CREATE INDEX IF NOT EXISTS idx_jit_requests_tenant_status ON jit_requests (tenant_id, status);
CREATE INDEX IF NOT EXISTS idx_jit_requests_expires_at ON jit_requests (expires_at) WHERE status = 'APPROVED';

-- ---------------------------------------------------------------------------
-- 2. Tamper-Evident Audit Events (Hash-Chained per Tenant)
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS audit_events (
    id              UUID PRIMARY KEY,
    tenant_id       VARCHAR(64) NOT NULL,
    sequence_num    BIGINT GENERATED ALWAYS AS IDENTITY,
    event_type      VARCHAR(64) NOT NULL,
    actor_sub       VARCHAR(128) NOT NULL,
    jti             VARCHAR(128),
    source_service  VARCHAR(64) NOT NULL,
    event_timestamp TIMESTAMPTZ NOT NULL,
    payload         JSONB NOT NULL DEFAULT '{}'::jsonb,
    prev_hash       VARCHAR(128) NOT NULL,
    current_hash    VARCHAR(128) NOT NULL,
    sig_alg         VARCHAR(32) NOT NULL DEFAULT 'ML-DSA-87',
    signature       TEXT,
    embedding       vector(384),
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_audit_events_tenant_seq ON audit_events (tenant_id, sequence_num DESC);
CREATE INDEX IF NOT EXISTS idx_audit_events_jti ON audit_events (jti);
CREATE INDEX IF NOT EXISTS idx_audit_events_embedding_hnsw ON audit_events USING hnsw (embedding vector_cosine_ops);

-- ---------------------------------------------------------------------------
-- 3. Global Session Revocation Logs
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS revocation_logs (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id       VARCHAR(64) NOT NULL,
    jti             VARCHAR(128) NOT NULL,
    actor_sub       VARCHAR(128) NOT NULL,
    reason          VARCHAR(256) NOT NULL,
    triggered_by    VARCHAR(128) NOT NULL, -- e.g., 'risk-scoring-worker' or SEC_ADMIN sub
    revoked_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    expires_at      TIMESTAMPTZ
);

CREATE INDEX IF NOT EXISTS idx_revocation_logs_tenant_jti ON revocation_logs (tenant_id, jti);

-- ---------------------------------------------------------------------------
-- 4. Row-Level Security (RLS) Policies
-- ---------------------------------------------------------------------------
ALTER TABLE jit_requests ENABLE ROW LEVEL SECURITY;
ALTER TABLE jit_requests FORCE ROW LEVEL SECURITY;

ALTER TABLE audit_events ENABLE ROW LEVEL SECURITY;
ALTER TABLE audit_events FORCE ROW LEVEL SECURITY;

ALTER TABLE revocation_logs ENABLE ROW LEVEL SECURITY;
ALTER TABLE revocation_logs FORCE ROW LEVEL SECURITY;

CREATE POLICY tenant_isolation_jit ON jit_requests
    USING (tenant_id = current_setting('app.current_tenant', true))
    WITH CHECK (tenant_id = current_setting('app.current_tenant', true));

CREATE POLICY tenant_isolation_audit ON audit_events
    USING (tenant_id = current_setting('app.current_tenant', true))
    WITH CHECK (tenant_id = current_setting('app.current_tenant', true));

CREATE POLICY tenant_isolation_revocations ON revocation_logs
    USING (tenant_id = current_setting('app.current_tenant', true))
    WITH CHECK (tenant_id = current_setting('app.current_tenant', true));

-- Grant permissions to application role
GRANT USAGE ON SCHEMA public TO zerotrust_app;
GRANT SELECT, INSERT, UPDATE ON jit_requests, audit_events, revocation_logs TO zerotrust_app;
GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO zerotrust_app;

-- Helper for scheduled JIT auto-expiry under FORCE ROW LEVEL SECURITY:
-- returns only tenant IDs that currently have APPROVED grants without exposing row data.
CREATE OR REPLACE FUNCTION get_active_jit_tenants()
RETURNS TABLE(tenant_id VARCHAR(64))
LANGUAGE sql
SECURITY DEFINER
SET search_path = public
AS $$
    SELECT DISTINCT jr.tenant_id
    FROM jit_requests jr
    WHERE jr.status = 'APPROVED'
      AND jr.expires_at <= NOW();
$$;

REVOKE ALL ON FUNCTION get_active_jit_tenants() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION get_active_jit_tenants() TO zerotrust_app;
