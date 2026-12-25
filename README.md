# ZeroTrust-AI Access & Audit Control Plane

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

An enterprise-grade, locally runnable **Zero Trust & Post-Quantum Cryptography (PQC)** microservice control plane aligned with **2026 NSA Zero Trust Guidelines**, **December 2026 NSA PQC Advisory**, and **NIST IR 8547 / FIPS 203–205**.

---

## Solution Maturity & Security Architecture Level

| Security Domain | Implemented Solution Level | Key Technologies & Standards |
| :--- | :--- | :--- |
| **Perimeter & Policy Enforcement** | Externalized Policy Decision Point (PDP) + Instant Kill Switch | Spring Cloud Gateway, **Open Policy Agent (OPA)** Rego (`OPAAuthorizationManager`), Redis `revoked:jti:{jti}`, sliding-window rate limiting, `X-User-*`/`X-Tenant-*` header stripping |
| **Privileged Access (PAM / JIT)** | Zero Standing Privilege with Human-in-the-Loop & Auto-Expiry | `identity-governance-service`, Keycloak Admin Client (`JIT_ELEVATED` sync), scheduled expiration |
| **Identity & Password Hardening** | OIDC PKCE + `Argon2id` Password Hashing | Keycloak 26 (`zerotrust` realm, `Argon2id` policy), `RS256` tokens tracked in `cbom.json` for `ML-DSA` migration |
| **Service-to-Service & Network** | Mutual TLS + Automated Short-Lived Certs + Dark-Service Ready | **Dapr mTLS** (`zerotrust.local`), **smallstep `step-ca`** (24h certs + Spring `SslBundles` hot-reload), optional **OpenZiti (`ziti-sdk-jvm`)** |
| **Thread / Context Isolation** | Virtual-Thread-Safe Scoped Context | **JDK 25 `ScopedValue<SecurityContext>` (JEP 506)** — zero `ThreadLocal` |
| **Post-Quantum Cryptography (PQC)** | **NIST Category 5** Crypto-Agile Provider + CycloneDX CBOM | `CryptoProvider` / `PqcCryptoProvider`: **ML-KEM-1024** (FIPS 203), **ML-DSA-87** (FIPS 204), **SLH-DSA-SHA2-256f** (FIPS 205), **HKDF-SHA512** (JEP 510), **HMAC-SHA512**, **AES-256-GCM**, **X25519MLKEM768** TLS 1.3 (JEP 527), `cbom.json` |
| **Tamper-Evident Audit & AI/RAG** | Persistent PQC-Signed Hash Chain + Multi-Tenant RLS + Vector Search | Kafka (`zerotrust.security.events`), `audit-stream-service`, **PostgreSQL 16 + `pgvector`** (`vector(384)` + HNSW index, `FORCE ROW LEVEL SECURITY`), **Splunk HEC** |
| **Automated Threat Response** | Real-Time Behavioral Anomaly Auto-Revocation | `risk-scoring-worker` (5x `403 ACCESS_DENIED` in 10s -> auto-writes `revoked:jti:{jti}` to Redis) |
| **Console, Observability & SAST** | Full-Stack Console + Metrics + Quality Gate | **React 19 + TypeScript** (4 screens + PQC Readiness), **Prometheus**, **Grafana**, **SonarQube** (`sonar-project.properties`) |

---

## Repository Structure

```text
zerotrust-control-plane/
├── docker-compose.yml              # PostgreSQL (pgvector), Redis, Kafka, Keycloak, OPA, step-ca, Dapr, Splunk, Prometheus, Grafana, SonarQube
├── pom.xml                         # Parent Maven POM (JDK 25, Spring Boot 3.5.0, Spring Cloud 2025.0.0, JaCoCo)
├── cbom.json                       # CycloneDX 1.6 Cryptographic Bill of Materials
├── sonar-project.properties        # SonarQube multi-module quality gate
├── db/init.sql                     # Schema, pgvector HNSW index, ML-DSA-87 audit columns, FORCE RLS policies
├── keycloak/realm-export.json      # Realm "zerotrust", Argon2id policy, roles, test users, OIDC clients
├── opa/policies/zerotrust.rego     # Centralized Rego RBAC/ABAC policies
├── dapr/components/mtls-config.yaml# Dapr mTLS & deny-by-default access control
├── prometheus/prometheus.yml       # Prometheus scrape targets (host.containers.internal)
├── docs/                           # INCEPTION.md, .drawio & .png diagrams (ERD, Sequence, Architecture), ui-prototype.html
├── scripts/                        # demo-403-spike.ps1 / .sh, rotate-mtls-certs.sh
├── zerotrust-common/               # ScopedValue SecurityContext, SecurityEvent, CryptoProvider & PqcCryptoProvider
├── api-gateway/                    # Port 8080: JWKS, OPAAuthorizationManager, Redis Kill Switch, Rate Limiter
├── identity-governance-service/    # Port 8081: JIT state machine, Keycloak sync, Manual Kill Switch
├── audit-stream-service/           # Port 8082: Kafka consumer, HKDF/HMAC-SHA512 + ML-DSA-87 signing, RLS, Splunk HEC
├── risk-scoring-worker/            # Port 8083: 5x 403s in 10s -> Redis auto-revocation
├── protected-domain-service/       # Port 8084: ScopedValue tenant API, Dapr mTLS, optional OpenZiti overlay
└── security-console-ui/            # Port 5173: React 19 + TypeScript + Keycloak OIDC PKCE
```

---

## Quick Start (Windows 11 + Podman CLI)

### 1. Start Infrastructure
```powershell
podman machine start
podman compose -f docker-compose.yml up -d
podman compose -f docker-compose.yml ps
```
*(Note: On Windows WSL2, ensure `C:\Users\<user>\.wslconfig` allocates at least `memory=8GB` if running the full stack including Splunk and SonarQube.)*

### 2. Build, Test & Run Backend Services (JDK 25 + Maven)
```powershell
mvn clean test

# Run each service in a separate terminal:
mvn -pl api-gateway spring-boot:run
mvn -pl protected-domain-service spring-boot:run
mvn -pl identity-governance-service spring-boot:run
mvn -pl audit-stream-service spring-boot:run
mvn -pl risk-scoring-worker spring-boot:run
```

### 3. Run Security Console UI
```powershell
cd security-console-ui
npm install
npm run dev
```
*(An offline interactive prototype is also available at [docs/ui-prototype.html](docs/ui-prototype.html).)*

### 4. Run Live 403-Spike Auto-Revocation Demo
```powershell
.\scripts\demo-403-spike.ps1
```

### 5. Rotate Short-Lived `step-ca` mTLS Certificates (Git Bash / WSL)
```bash
./scripts/rotate-mtls-certs.sh
```

---

## Service URLs & Test Credentials

| Component | URL | Credentials / Role |
| :--- | :--- | :--- |
| Security Console UI | `http://localhost:5173` | Keycloak OIDC (`Password123!` for all users) |
| Test Users (`tenant-alpha`) | `alice` (`USER`), `bob` (`APPROVER`), `carol` (`AUDITOR`), `dave` (`SEC_ADMIN`) | Password: `Password123!` |
| Test User (`tenant-beta`) | `eve` (`USER` — verifies PostgreSQL RLS isolation) | Password: `Password123!` |
| API Gateway | `http://localhost:8080` | Bearer JWT |
| Keycloak Admin | `http://localhost:8180` | `admin` / `admin` |
| OPA Policy Server | `http://localhost:8181` | `/v1/data/zerotrust/allow` |
| step-ca | `https://localhost:9443` | Provisioner: `zerotrust-acme` |
| Prometheus / Grafana | `http://localhost:9090` / `http://localhost:3000` | Grafana: `admin` / `admin` |
| Splunk Web / HEC | `http://localhost:8000` / `:8088` | `admin` / `SplunkAdmin123!` |
| SonarQube | `http://localhost:9000` | `admin` / `admin` |

---

## License

This project is open source and licensed under the [MIT License](LICENSE).
