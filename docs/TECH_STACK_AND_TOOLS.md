# Tools, Programming Languages & Problem-Solution Mapping

This document catalogs every programming language, framework, cryptographic API, infrastructure component, and DevSecOps tool used in the **ZeroTrust-AI Access & Audit Control Plane**, explaining **which problem it solves** and **where it is implemented**.

---

## 1. Programming Languages & Query Languages

| Language / Standard | Version | Problem Solved | Where Used |
| :--- | :--- | :--- | :--- |
| **Java** | **JDK 25** | Primary backend language providing virtual threads, `ScopedValue` (JEP 506), `KDF` (JEP 510), `KEM` (JEP 452/496), `ML-DSA` (JEP 497), `SLH-DSA`, and Hybrid TLS 1.3 (JEP 527). | `zerotrust-common`, `api-gateway`, `identity-governance-service`, `audit-stream-service`, `risk-scoring-worker`, `protected-domain-service` |
| **TypeScript** | `~5.7.2` | Type-safe frontend state, OIDC JWT claim parsing, and API contracts for the security console. | `security-console-ui/src/**` |
| **SQL (PostgreSQL)** | `16` (`pgvector`) | Relational schema, `FORCE ROW LEVEL SECURITY` (`app.current_tenant`), and `pgvector` HNSW cosine-similarity indexing. | [db/init.sql](file:///c:/workspace/private/iam-user/zero-trust/db/init.sql) |
| **Rego** | OPA v1 | Declarative, decoupled RBAC/ABAC authorization policies evaluated outside application code. | [opa/policies/zerotrust.rego](file:///c:/workspace/private/iam-user/zero-trust/opa/policies/zerotrust.rego) |
| **PowerShell & Bash** | PS 5.1+ / Bash | Cross-platform Windows 11 & Linux/Git Bash automation for the live 403-spike revocation demo and `step-ca` certificate rotation. | [scripts/demo-403-spike.ps1](file:///c:/workspace/private/iam-user/zero-trust/scripts/demo-403-spike.ps1), [scripts/demo-403-spike.sh](file:///c:/workspace/private/iam-user/zero-trust/scripts/demo-403-spike.sh), [scripts/rotate-mtls-certs.sh](file:///c:/workspace/private/iam-user/zero-trust/scripts/rotate-mtls-certs.sh) |
| **HTML5 / CSS3 / Vanilla JS** | — | Zero-dependency, offline-runnable interactive UI prototype for stakeholder walkthroughs. | [docs/ui-prototype.html](file:///c:/workspace/private/iam-user/zero-trust/docs/ui-prototype.html) |

---

## 2. Backend Frameworks, SDKs & Cryptographic APIs

| Framework / Library | Version | Problem Solved | Where Used |
| :--- | :--- | :--- | :--- |
| **Spring Boot & Spring Cloud Gateway** | `3.5.0` / `2025.0.0` | Reactive API Gateway routing, OAuth2 JWT resource server validation, JDBC/Kafka/Redis integration, and `SslBundles` hot-reload. | [pom.xml](file:///c:/workspace/private/iam-user/zero-trust/pom.xml), `api-gateway`, all services |
| **JDK 25 `ScopedValue` (JEP 506)** | JDK 25 | Eliminates `ThreadLocal` context leakage across virtual threads when propagating `tenantId`, `actorSub`, `jti`, and `roles`. | [SecurityContextHolder.java](file:///c:/workspace/private/iam-user/zero-trust/zerotrust-common/src/main/java/com/zerotrust/common/security/SecurityContextHolder.java), [ScopedValueSecurityFilter.java](file:///c:/workspace/private/iam-user/zero-trust/protected-domain-service/src/main/java/com/zerotrust/domain/filter/ScopedValueSecurityFilter.java) |
| **JDK 25 PQC (`ML-KEM-1024`, `ML-DSA-87`, `SLH-DSA-256`, `HKDF-SHA512`)** | JDK 25 | Quantum-safe key encapsulation (FIPS 203), persistent audit signatures (FIPS 204), hash-based signatures (FIPS 205), key derivation (JEP 510), `HMAC-SHA512`, and `AES-256-GCM` behind a crypto-agile `CryptoProvider`. | [CryptoProvider.java](file:///c:/workspace/private/iam-user/zero-trust/zerotrust-common/src/main/java/com/zerotrust/common/crypto/CryptoProvider.java), [PqcCryptoProvider.java](file:///c:/workspace/private/iam-user/zero-trust/zerotrust-common/src/main/java/com/zerotrust/common/crypto/PqcCryptoProvider.java), [TenantHashChainService.java](file:///c:/workspace/private/iam-user/zero-trust/audit-stream-service/src/main/java/com/zerotrust/audit/service/TenantHashChainService.java) |
| **Dapr Java SDK & Control Plane** | `1.13.1` / `1.14.4` | Eliminates implicit internal network trust via `dapr-sentry` mTLS and deny-by-default service invocation policies. | [mtls-config.yaml](file:///c:/workspace/private/iam-user/zero-trust/dapr/components/mtls-config.yaml), `protected-domain-service` |
| **OpenZiti (`ziti-sdk-jvm`)** | `0.27.3` | Optional dark-service zero-trust overlay binding with zero open inbound network ports. | [OpenZitiConfig.java](file:///c:/workspace/private/iam-user/zero-trust/protected-domain-service/src/main/java/com/zerotrust/domain/config/OpenZitiConfig.java) |
| **Keycloak Admin Client** | `26.0.3` | Programmatically grants and revokes temporary `JIT_ELEVATED` realm roles upon JIT approval/expiration. | [KeycloakRoleSyncService.java](file:///c:/workspace/private/iam-user/zero-trust/identity-governance-service/src/main/java/com/zerotrust/governance/service/KeycloakRoleSyncService.java) |

---

## 3. Frontend Stack

| Tool / Library | Version | Problem Solved | Where Used |
| :--- | :--- | :--- | :--- |
| **React** | `19.0.0` | Component-based Security Console UI (Posture Dashboard, JIT Queue, Live Audit Timeline, Session Kill Switch). | [security-console-ui/package.json](file:///c:/workspace/private/iam-user/zero-trust/security-console-ui/package.json) |
| **Vite** | `6.0.7` | Fast local dev server (`:5173`) and `/api` proxy to `api-gateway` (`:8080`). | [vite.config.ts](file:///c:/workspace/private/iam-user/zero-trust/security-console-ui/vite.config.ts) |
| **oidc-client-ts** | `3.1.0` | Standards-compliant OIDC Authorization Code + PKCE login flow against Keycloak. | [oidcConfig.ts](file:///c:/workspace/private/iam-user/zero-trust/security-console-ui/src/auth/oidcConfig.ts) |

---

## 4. Infrastructure, Security & Observability Tools

| Tool / Container | Purpose & Problem Solved | Config / Manifest |
| :--- | :--- | :--- |
| **Podman & Podman Compose** | Rootless/WSL2 local container orchestration for the entire infrastructure stack on Windows 11. | [docker-compose.yml](file:///c:/workspace/private/iam-user/zero-trust/docker-compose.yml) |
| **PostgreSQL 16 + `pgvector`** | Multi-tenant persistence (`jit_requests`, `audit_events`, `revocation_logs`) with `FORCE ROW LEVEL SECURITY` and HNSW vector similarity indexing. | [db/init.sql](file:///c:/workspace/private/iam-user/zero-trust/db/init.sql) |
| **Redis 7** | Sub-millisecond global session kill switch (`revoked:jti:{jti}`) and sliding-window rate limiting (`ratelimit:{tenantId}:{sub}`). | [ZeroTrustGatewayFilter.java](file:///c:/workspace/private/iam-user/zero-trust/api-gateway/src/main/java/com/zerotrust/gateway/filter/ZeroTrustGatewayFilter.java), [ForbiddenSpikeDetector.java](file:///c:/workspace/private/iam-user/zero-trust/risk-scoring-worker/src/main/java/com/zerotrust/risk/service/ForbiddenSpikeDetector.java) |
| **Apache Kafka 3.8 (KRaft)** | Ordered, tenant-partitioned (`tenantId`, 3 partitions) security event streaming (`zerotrust.security.events`). | [docker-compose.yml](file:///c:/workspace/private/iam-user/zero-trust/docker-compose.yml#L40-L82) |
| **Keycloak 26** | Centralized OIDC/JWKS identity provider with `tenant_id` / `roles` mappers and `Argon2id` password hashing. | [keycloak/realm-export.json](file:///c:/workspace/private/iam-user/zero-trust/keycloak/realm-export.json) |
| **Open Policy Agent (OPA)** | Externalized Rego policy engine queried by `OPAAuthorizationManager` at the API Gateway. | [zerotrust.rego](file:///c:/workspace/private/iam-user/zero-trust/opa/policies/zerotrust.rego), [OPAAuthorizationManager.java](file:///c:/workspace/private/iam-user/zero-trust/api-gateway/src/main/java/com/zerotrust/gateway/security/OPAAuthorizationManager.java) |
| **smallstep `step-ca`** | Automated internal Certificate Authority issuing short-lived (24h) mTLS certificates for Spring Boot `SslBundles`. | [rotate-mtls-certs.sh](file:///c:/workspace/private/iam-user/zero-trust/scripts/rotate-mtls-certs.sh) |
| **Splunk (HEC)** | Enterprise SIEM ingestion of tamper-evident, hash-chained audit events over HTTP Event Collector. | [SplunkHecClient.java](file:///c:/workspace/private/iam-user/zero-trust/audit-stream-service/src/main/java/com/zerotrust/audit/service/SplunkHecClient.java) |
| **Prometheus & Grafana** | Scrapes `/actuator/prometheus` (`gateway_revoked_token_hits_total`, `jit_approval_latency_seconds`, `audit_hash_chain_failures_total`) and visualizes posture dashboards. | [prometheus/prometheus.yml](file:///c:/workspace/private/iam-user/zero-trust/prometheus/prometheus.yml) |
| **SonarQube & JaCoCo** | Static Application Security Testing (SAST) and code coverage gate (`0` Blocker/Critical vulnerabilities, `>= 80%` filter coverage). | [sonar-project.properties](file:///c:/workspace/private/iam-user/zero-trust/sonar-project.properties) |
| **CycloneDX CBOM & Draw.io** | Machine-readable cryptographic inventory (`cbom.json`) and editable architecture/ERD/sequence diagrams. | [cbom.json](file:///c:/workspace/private/iam-user/zero-trust/cbom.json), `docs/*.drawio` |
