# ZeroTrust-AI Access & Audit Control Plane — Project Inception & Requirements Understanding

**Status:** Draft (Inception)  
**Target Standard:** 2026 NSA Zero Trust Guidelines  
**Target Environment:** Windows 11 (PowerShell / Git Bash) + Docker / Podman Compose (100% Locally Runnable MVP)

---

## 1. Executive Summary & Vision

The **ZeroTrust-AI Access & Audit Control Plane** is a locally runnable, production-grade MVP designed to eliminate **standing privileged access**, **implicit internal network trust**, and **slow JWT revocation** in distributed microservice architectures.

The platform enforces continuous verification across four core pillars:
1. **Just-in-Time (JIT) Privileged Access:** Time-bound privilege elevation with human-in-the-loop approval and automatic expiration.
2. **Zero Implicit Internal Trust (Dapr mTLS):** Mutual TLS for service-to-service communication, paired with strict request-scoped identity propagation via JDK 25 `ScopedValue`.
3. **Instant Global Session Revocation (Kill Switch):** Sub-millisecond Redis-backed `jti` revocation checked on every API Gateway request, triggered either manually by a Security Admin or automatically by an anomaly-detection worker.
4. **Tamper-Evident Audit Trail:** All security events streamed via Kafka, cryptographically hash-chained per tenant using JDK 25 HKDF + SHA-256, persisted in PostgreSQL with Row-Level Security (RLS), and forwarded to Splunk HEC.

---

## 2. Personas & Role-Based Access Control (Keycloak Realm: `zerotrust`)

| Role | Primary Responsibilities | Key Interactions |
| :--- | :--- | :--- |
| `USER` | Requests temporary elevated access (JIT) and accesses protected domain APIs. | Submits JIT requests; uses issued tokens until expiry or revocation. |
| `APPROVER` | Reviews, approves, or denies pending JIT privileged access requests. | Uses the **JIT Approval Queue** in the Security Console UI. |
| `AUDITOR` | Inspects security events, verifies hash-chain integrity, and reviews revocation history. | Uses the **Live Audit Timeline** and Splunk dashboards. |
| `SEC_ADMIN` | Monitors overall security posture and executes emergency session revocations. | Uses the **Posture Dashboard** and **Session Kill Switch**. |

---

## 3. Functional Requirements

### FR-1: API Gateway Enforcement (`api-gateway`)
- **JWT Validation:** Validate incoming Bearer JWTs against the Keycloak JWKS endpoint.
- **Instant Revocation Check:** Query Redis for `revoked:jti:{jti}` on every request. If present, immediately reject with `401 Unauthorized` and increment `gateway_revoked_token_hits_total`.
- **Header Sanitization:** Strip any untrusted incoming `X-User-*` and `X-Tenant-*` headers before routing downstream.
- **Rate Limiting:** Enforce a Redis sliding-window rate limit keyed by `ratelimit:{tenantId}:{sub}` with a `60s` TTL.

### FR-2: Just-in-Time Privileged Access (`identity-governance-service`)
- **JIT Lifecycle State Machine:** Manage requests through `PENDING` -> `APPROVED` / `DENIED` -> `EXPIRED` / `REVOKED`.
- **Keycloak Integration:** Use the Keycloak Admin Client to grant temporary role/privilege assignments upon approval and revoke them automatically upon expiration.
- **Event Emission:** Emit lifecycle events (`JIT_REQUESTED`, `JIT_APPROVED`, `JIT_DENIED`, `JIT_EXPIRED`) to Kafka (`zerotrust.security.events`).
- **Metrics:** Record approval latency via `jit_approval_latency_seconds`.

### FR-3: Zero-Trust Protected Domain API (`protected-domain-service`)
- **Dapr mTLS:** Enforce Dapr sidecar mTLS for service-to-service calls (no implicit trust).
- **Scoped Identity Context:** Propagate `tenantId`, `actorSub`, and `jti` using JDK 25 `ScopedValue<SecurityContext>` (JEP 506) instead of `ThreadLocal`.
- **Authorization & Telemetry:** Enforce tenant/role checks and emit `403 Forbidden` / access events to Kafka for downstream risk scoring and auditing.

### FR-4: Tamper-Evident Audit Pipeline (`audit-stream-service`)
- **Kafka Consumption:** Consume from `zerotrust.security.events` (3 partitions, keyed by `tenantId`).
- **Per-Tenant Key Derivation:** Derive tenant-specific HMAC/hash keys using JDK 25 `javax.crypto.KDF` (HKDF, JEP 510).
- **SHA-256 Hash Chaining:** Compute `current_hash` from the event payload + `prev_hash` (per tenant) and store in `audit_events`. Increment `audit_hash_chain_failures_total` on verification/chain anomalies.
- **PostgreSQL RLS:** Persist `audit_events` under PostgreSQL Row-Level Security using `current_setting('app.current_tenant', true)`.
- **SIEM Forwarding:** Forward normalized audit events to Splunk via HTTP Event Collector (HEC).

### FR-5: Automated Risk Scoring & Auto-Revocation (`risk-scoring-worker`)
- **Anomaly Detection:** Consume `zerotrust.security.events` and track `403` authorization failures in a sliding `10s` window per `(tenantId, jti)` / actor.
- **Automated Kill Switch:** When **5x `403`s occur within 10 seconds**, automatically write `revoked:jti:{jti}` to Redis, record the action in PostgreSQL `revocation_logs`, and emit a revocation event.

### FR-6: Security Console UI (`security-console-ui`)
- **Tech Stack:** React 19 + TypeScript with Keycloak OIDC login.
- **Four Core Screens:**
  1. **Posture Dashboard:** Live metrics, active JIT sessions, revocation counts, and system health.
  2. **JIT Approval Queue:** Approver workflow to inspect, approve, or reject pending elevation requests.
  3. **Live Audit Timeline:** Filterable, tenant-scoped view of hash-chained audit events and chain integrity status.
  4. **Session Kill Switch:** Manual `SEC_ADMIN` interface to inspect active `jti` sessions and trigger instant global revocation.

---

## 4. Non-Functional Requirements & Technical Constraints

| Category | Requirement |
| :--- | :--- |
| **Java Runtime** | JDK 25 (mandatory use of `ScopedValue` JEP 506 and `javax.crypto.KDF` JEP 510; no `ThreadLocal` for security context). |
| **Backend Framework** | Spring Boot 3.x (multi-module Maven project with parent `pom.xml`). |
| **Frontend** | React 19 + TypeScript. |
| **Messaging** | Apache Kafka topic `zerotrust.security.events` (3 partitions, keyed by `tenantId`). |
| **Database** | PostgreSQL with RLS enabled on `jit_requests`, `audit_events`, and `revocation_logs`. |
| **Observability** | Prometheus scraping `/actuator/prometheus` across all Spring Boot services + Grafana dashboards. |
| **Code Quality & Security Gate** | `sonar-project.properties` enforcing 0 new Blocker/Critical vulnerabilities and `>= 80%` test coverage on security filters. |
| **OS & Tooling** | Windows 11 compatible (PowerShell / Git Bash paths, LF/CRLF safe scripts), Docker / Podman Compose. |

---

## 5. System Architecture & Data Contracts

### 5.1 Repository Layout
```text
zerotrust-control-plane/
├── docker-compose.yml              # PostgreSQL, Redis, Kafka, Keycloak, Splunk, Prometheus, Grafana, SonarQube (+ Dapr)
├── keycloak/realm-export.json      # Realm "zerotrust", roles (USER, APPROVER, AUDITOR, SEC_ADMIN), test users
├── prometheus/prometheus.yml       # Scrapes /actuator/prometheus on all Spring Boot services
├── db/init.sql                     # Schema + RLS policies (jit_requests, audit_events, revocation_logs)
├── pom.xml                         # Parent Maven POM (Java 25, Spring Boot 3.x)
├── api-gateway/                    # Spring Cloud Gateway: JWKS, Redis revocation, rate limit, header stripping
├── identity-governance-service/    # JIT state machine, Keycloak Admin Client, Kafka producer
├── audit-stream-service/           # Kafka consumer, HKDF + SHA-256 hash chain, PostgreSQL RLS, Splunk HEC
├── risk-scoring-worker/            # Kafka consumer, 5x 403s in 10s detector -> Redis revoked:jti
├── protected-domain-service/       # Dapr mTLS + ScopedValue<SecurityContext> sample API
├── security-console-ui/            # React 19 + TypeScript (4 screens + Keycloak OIDC)
├── sonar-project.properties        # SonarQube quality gate configuration
└── README.md                       # Setup, architecture, and verification guide
```

### 5.2 High-Level Architecture

```mermaid
flowchart LR
    UI["Security Console UI<br/>(React 19 + OIDC)"] -->|"Bearer JWT"| GW["API Gateway<br/>(JWKS + Redis Kill Switch + Rate Limit)"]
    KC["Keycloak<br/>(Realm: zerotrust)"] -.->|"JWKS / OIDC"| GW
    KC -.->|"OIDC Login"| UI

    GW -->|"Check revoked:jti & ratelimit"| REDIS[("Redis")]
    GW -->|"Dapr mTLS / HTTP"| IGS["Identity Governance Service<br/>(JIT State Machine)"]
    GW -->|"Dapr mTLS / HTTP"| PDS["Protected Domain Service<br/>(ScopedValue Context)"]

    IGS -->|"Admin API"| KC
    IGS -->|"jit_requests"| PG[("PostgreSQL<br/>(RLS Enabled)")]

    GW & IGS & PDS -->|"zerotrust.security.events<br/>(key: tenantId)"| KAFKA["Apache Kafka<br/>(3 Partitions)"]

    KAFKA --> ASS["Audit Stream Service<br/>(HKDF + SHA-256 Chain)"]
    KAFKA --> RSW["Risk Scoring Worker<br/>(5x 403 in 10s)"]

    ASS -->|"audit_events"| PG
    ASS -->|"HEC"| SPLUNK["Splunk"]
    RSW -->|"Write revoked:jti:{jti}"| REDIS
    RSW -->|"revocation_logs"| PG

    PROM["Prometheus"] -->|"Scrape /actuator/prometheus"| GW & IGS & ASS & RSW & PDS
    GRAF["Grafana"] --> PROM
```

### 5.3 Kafka Event Envelope (`zerotrust.security.events`)
All services must publish events using a standardized JSON envelope, partitioned by `tenantId`:
```json
{
  "eventId": "uuid-v4",
  "tenantId": "tenant-alpha",
  "eventType": "ACCESS_DENIED | JIT_REQUESTED | JIT_APPROVED | JIT_EXPIRED | SESSION_REVOKED | API_ACCESS",
  "actorSub": "user-uuid",
  "jti": "jwt-id-uuid",
  "sourceService": "api-gateway | identity-governance-service | protected-domain-service | risk-scoring-worker",
  "timestamp": "2026-12-17T16:00:00Z",
  "payload": {}
}
```

### 5.4 PostgreSQL Schema & Row-Level Security (RLS)
- **Tables:**
  - `jit_requests` — tracks requester, target role, justification, status, approver, `expires_at`, `tenant_id`.
  - `audit_events` — stores immutable audit records with `prev_hash`, `current_hash`, `tenant_id`, and event metadata.
  - `revocation_logs` — records manual and automated `jti` revocations, reason, trigger source, and `tenant_id`.
- **RLS Policy:** Every table enforces `USING (tenant_id = current_setting('app.current_tenant', true))` so database connections can only read/write rows for the active tenant context.

---

## 6. Phased Delivery Plan

| Phase | Deliverables | Exit Criteria / Verification |
| :--- | :--- | :--- |
| **Phase 1: Infrastructure & Data** | `docker-compose.yml`, `keycloak/realm-export.json`, `prometheus/prometheus.yml`, `init.sql` (schema + RLS). | All infra containers healthy; Keycloak `zerotrust` realm imported; PostgreSQL RLS policies verified. |
| **Phase 2: Gateway & Protected Core** | Parent `pom.xml`, `api-gateway`, `protected-domain-service` with JWKS validation, Redis revocation/rate-limit filters, `ScopedValue<SecurityContext>`, and Dapr mTLS setup. | Valid JWT reaches `protected-domain-service`; `revoked:jti:{jti}` in Redis returns `401`; `X-User-*`/`X-Tenant-*` headers stripped. |
| **Phase 3: Governance, Audit & Risk** | `identity-governance-service`, `audit-stream-service` (HKDF + SHA-256 chain + Splunk HEC), `risk-scoring-worker` (5x 403s in 10s). | JIT approval updates Keycloak role and auto-expires; audit rows hash-chained in Postgres & visible in Splunk; 5x 403s auto-revokes `jti` in Redis. |
| **Phase 4: Security Console UI** | `security-console-ui` (React 19 + TS) with Keycloak OIDC login and 4 screens (Posture, JIT Queue, Audit Timeline, Kill Switch). | Users can log in via Keycloak, approve JIT requests, view live audit chain, and trigger manual kill switch. |
| **Phase 5: Quality Gate & Demo** | `sonar-project.properties`, PowerShell/Bash end-to-end 403-spike demo script, concise `README.md`. | Demo script proves live 403 spike -> instant `401` revocation; SonarQube gate configured for `>= 80%` filter coverage and 0 Blocker/Critical issues. |

---

## 7. Prompt Review: Identified Gaps, Risks & Decisions Needed Before Phase 1

During requirements analysis of the source prompt, the following architectural and operational items were identified and should be accounted for during implementation:

1. **Dapr mTLS Sidecars in `docker-compose.yml`:**  
   The prompt specifies Dapr mTLS for `protected-domain-service`, while the `docker-compose.yml` summary lists infrastructure services (Postgres, Redis, Kafka, Keycloak, Splunk, Prometheus, Grafana, SonarQube). To achieve genuine local Dapr mTLS, Phase 1/2 must include `dapr-placement` and `dapr-sentry` (CA) containers plus `daprd` sidecars for participating services.
2. **JDK 25 + Spring Boot 3.x Compatibility:**  
   Spring Boot 3.x releases have specific JDK bytecode/ASM/ByteBuddy/Lombok ceilings. We should pin the latest Spring Boot 3.5.x (or 4.0 if appropriate) and compatible Maven compiler/Lombok versions that cleanly support JDK 25 (`--release 25`, `ScopedValue` JEP 506, and `javax.crypto.KDF` JEP 510).
3. **Keycloak JWT Claims (`tenant_id` & `jti`):**  
   `realm-export.json` must include a custom Protocol Mapper for `tenant_id` on test users and ensure `jti` is included in access tokens so `api-gateway`, `ScopedValue`, and `risk-scoring-worker` operate on a consistent contract.
4. **403 Event Emission for Risk Scoring:**  
   For `risk-scoring-worker` to detect 5x `403`s in 10s, both `api-gateway` (if role/route-level 403s occur) and `protected-domain-service` must publish `ACCESS_DENIED` events containing `jti` and `tenantId` to `zerotrust.security.events`.
5. **Audit Hash-Chain Concurrency:**  
   Computing `prev_hash -> current_hash` per tenant requires strict ordering. Partitioning `zerotrust.security.events` by `tenantId` ensures single-partition ordering, and `audit-stream-service` should serialize DB writes per tenant (e.g., via `SELECT ... FOR UPDATE` on a tenant chain head or single-threaded partition consumption).
6. **Local Resource Footprint (Windows 11):**  
   Running Keycloak, Kafka, PostgreSQL, Redis, Splunk Enterprise, SonarQube, Prometheus, Grafana, and 5 Java services simultaneously typically requires **16–32 GB RAM**. Configuring JVM heap limits (`-Xmx`) and Docker Compose profiles (e.g., optional `sonarqube` / `splunk` profiles or lightweight HEC mock fallback) will prevent OOMs on 16 GB machines.
7. **Splunk HEC Pre-Provisioning:**  
   The Splunk container should be pre-configured via environment variables (`SPLUNK_GENERAL_TERMS`, `SPLUNK_HEC_TOKEN`) so `audit-stream-service` can stream events immediately without manual Splunk UI setup.

---

## 8. Post-Quantum Cryptography (PQC) Alignment Addendum (NSA Dec 2026 / NIST IR 8547)

To align the MVP with December 2026 NSA PQC guidance and NIST IR 8547 timelines using native **JDK 25** APIs (no external BouncyCastle dependency required), the following 6 targeted patches are approved for integration into Phases 2–4:

| # | Area | Existing Baseline | PQC Patch (JDK 25 Native) | Target Files |
| :--- | :--- | :--- | :--- | :--- |
| 1 | **Gateway & Service TLS** | Classical TLS 1.3 (`x25519` / RSA) | Hybrid TLS 1.3 (`X25519MLKEM768`) via `-Djdk.tls.namedGroups=X25519MLKEM768,x25519,secp256r1` | JVM startup / `api-gateway` & service configs |
| 2 | **Audit Trail Signing** | SHA-256 hash chain only | SHA-256 + `ML-DSA-65` (FIPS 204) signature per `audit_events` row (`signature`, `sig_alg`) | `db/init.sql`, `audit-stream-service` |
| 3 | **Internal Key Exchange** | HKDF (`javax.crypto.KDF`) only | `ML-KEM-768` (FIPS 203) key encapsulation via `javax.crypto.KEM` + HKDF | `zerotrust-common`, `audit-stream-service` |
| 4 | **Crypto-Agility** | Hardcoded algorithm calls | Pluggable `CryptoProvider` interface + `PqcCryptoProvider` | `zerotrust-common` |
| 5 | **Cryptographic Inventory** | None | Root-level CycloneDX `cbom.json` powering a **PQC Readiness** card on the Posture Dashboard | `cbom.json`, `security-console-ui` (Phase 4) |
| 6 | **Identity Token Signing** | Keycloak `RS256` | Tracked in `cbom.json` as `PLANNED_MIGRATION_TO_ML_DSA` while internal trust uses PQC | `cbom.json` |

