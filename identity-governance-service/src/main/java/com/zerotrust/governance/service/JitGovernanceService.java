package com.zerotrust.governance.service;

import com.zerotrust.common.event.SecurityEvent;
import com.zerotrust.common.event.SecurityTopics;
import com.zerotrust.governance.model.JitRequest;
import io.micrometer.core.instrument.MeterRegistry;
import io.micrometer.core.instrument.Timer;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.core.RowMapper;
import org.springframework.kafka.core.KafkaTemplate;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.sql.Timestamp;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.UUID;

@Service
public class JitGovernanceService {

    private static final RowMapper<JitRequest> JIT_ROW_MAPPER = (rs, rowNum) -> new JitRequest(
            UUID.fromString(rs.getString("id")),
            rs.getString("tenant_id"),
            rs.getString("requester_sub"),
            rs.getString("requester_name"),
            rs.getString("target_role"),
            rs.getString("justification"),
            rs.getString("status"),
            rs.getString("approver_sub"),
            rs.getTimestamp("requested_at").toInstant(),
            toInstant(rs.getTimestamp("decided_at")),
            toInstant(rs.getTimestamp("expires_at"))
    );

    private final JdbcTemplate jdbcTemplate;
    private final KeycloakRoleSyncService keycloakRoleSyncService;
    private final KafkaTemplate<String, SecurityEvent> kafkaTemplate;
    private final Timer approvalLatencyTimer;
    private final long defaultTtlMinutes;

    public JitGovernanceService(
            JdbcTemplate jdbcTemplate,
            KeycloakRoleSyncService keycloakRoleSyncService,
            KafkaTemplate<String, SecurityEvent> kafkaTemplate,
            MeterRegistry meterRegistry,
            @Value("${zerotrust.jit.default-ttl-minutes:15}") long defaultTtlMinutes
    ) {
        this.jdbcTemplate = jdbcTemplate;
        this.keycloakRoleSyncService = keycloakRoleSyncService;
        this.kafkaTemplate = kafkaTemplate;
        this.defaultTtlMinutes = defaultTtlMinutes;
        this.approvalLatencyTimer = Timer.builder("jit_approval_latency_seconds")
                .description("Latency between JIT request submission and approval decision")
                .register(meterRegistry);
    }

    @Transactional
    public JitRequest createRequest(
            String tenantId,
            String requesterSub,
            String requesterName,
            String targetRole,
            String justification,
            String jti
    ) {
        setTenantContext(tenantId);
        UUID id = UUID.randomUUID();
        Instant now = Instant.now();

        jdbcTemplate.update(
                """
                INSERT INTO jit_requests (id, tenant_id, requester_sub, requester_name, target_role, justification, status, requested_at)
                VALUES (?, ?, ?, ?, ?, ?, 'PENDING', ?)
                """,
                id, tenantId, requesterSub, requesterName, targetRole, justification, Timestamp.from(now)
        );

        emitEvent(tenantId, "JIT_REQUESTED", requesterSub, jti, Map.of(
                "requestId", id.toString(),
                "targetRole", targetRole,
                "justification", justification
        ));

        return findById(tenantId, id);
    }

    @Transactional(readOnly = true)
    public List<JitRequest> listRequests(String tenantId) {
        setTenantContext(tenantId);
        return jdbcTemplate.query(
                "SELECT * FROM jit_requests ORDER BY requested_at DESC LIMIT 100",
                JIT_ROW_MAPPER
        );
    }

    @Transactional
    public JitRequest approveRequest(String tenantId, UUID requestId, String approverSub, Long ttlMinutes, String jti) {
        setTenantContext(tenantId);
        JitRequest existing = findById(tenantId, requestId);
        if (!"PENDING".equals(existing.status())) {
            throw new IllegalStateException("JIT request is not PENDING: " + existing.status());
        }

        Instant now = Instant.now();
        long effectiveTtl = (ttlMinutes != null && ttlMinutes > 0) ? ttlMinutes : defaultTtlMinutes;
        Instant expiresAt = now.plus(Duration.ofMinutes(effectiveTtl));

        jdbcTemplate.update(
                """
                UPDATE jit_requests
                SET status = 'APPROVED', approver_sub = ?, decided_at = ?, expires_at = ?
                WHERE id = ? AND status = 'PENDING'
                """,
                approverSub, Timestamp.from(now), Timestamp.from(expiresAt), requestId
        );

        approvalLatencyTimer.record(Duration.between(existing.requestedAt(), now));
        keycloakRoleSyncService.assignRealmRole(existing.requesterSub(), existing.targetRole());

        emitEvent(tenantId, "JIT_APPROVED", approverSub, jti, Map.of(
                "requestId", requestId.toString(),
                "requesterSub", existing.requesterSub(),
                "targetRole", existing.targetRole(),
                "expiresAt", expiresAt.toString()
        ));

        return findById(tenantId, requestId);
    }

    @Transactional
    public JitRequest denyRequest(String tenantId, UUID requestId, String approverSub, String jti) {
        setTenantContext(tenantId);
        JitRequest existing = findById(tenantId, requestId);
        if (!"PENDING".equals(existing.status())) {
            throw new IllegalStateException("JIT request is not PENDING: " + existing.status());
        }

        Instant now = Instant.now();
        jdbcTemplate.update(
                """
                UPDATE jit_requests
                SET status = 'DENIED', approver_sub = ?, decided_at = ?
                WHERE id = ? AND status = 'PENDING'
                """,
                approverSub, Timestamp.from(now), requestId
        );

        emitEvent(tenantId, "JIT_DENIED", approverSub, jti, Map.of(
                "requestId", requestId.toString(),
                "requesterSub", existing.requesterSub(),
                "targetRole", existing.targetRole()
        ));

        return findById(tenantId, requestId);
    }

    @Scheduled(fixedDelayString = "${zerotrust.jit.expiry-check-interval-ms:15000}")
    @Transactional
    public void expireElapsedGrants() {
        List<String> tenants = jdbcTemplate.queryForList(
                "SELECT DISTINCT tenant_id FROM jit_requests WHERE status = 'APPROVED'",
                String.class
        );
        Instant now = Instant.now();
        for (String tenantId : tenants) {
            setTenantContext(tenantId);
            List<JitRequest> expired = jdbcTemplate.query(
                    "SELECT * FROM jit_requests WHERE status = 'APPROVED' AND expires_at <= ?",
                    JIT_ROW_MAPPER,
                    Timestamp.from(now)
            );
            for (JitRequest req : expired) {
                jdbcTemplate.update("UPDATE jit_requests SET status = 'EXPIRED' WHERE id = ?", req.id());
                keycloakRoleSyncService.revokeRealmRole(req.requesterSub(), req.targetRole());
                emitEvent(tenantId, "JIT_EXPIRED", req.requesterSub(), "system-scheduler", Map.of(
                        "requestId", req.id().toString(),
                        "targetRole", req.targetRole()
                ));
            }
        }
    }

    private JitRequest findById(String tenantId, UUID id) {
        setTenantContext(tenantId);
        List<JitRequest> results = jdbcTemplate.query(
                "SELECT * FROM jit_requests WHERE id = ?",
                JIT_ROW_MAPPER,
                id
        );
        if (results.isEmpty()) {
            throw new IllegalArgumentException("JIT request not found: " + id);
        }
        return results.getFirst();
    }

    private void setTenantContext(String tenantId) {
        jdbcTemplate.queryForObject(
                "SELECT set_config('app.current_tenant', ?, true)",
                String.class,
                tenantId
        );
    }

    private void emitEvent(String tenantId, String eventType, String actorSub, String jti, Map<String, Object> payload) {
        kafkaTemplate.send(
                SecurityTopics.SECURITY_EVENTS,
                tenantId,
                SecurityEvent.of(tenantId, eventType, actorSub, jti, "identity-governance-service", payload)
        );
    }

    private static Instant toInstant(Timestamp ts) {
        return ts == null ? null : ts.toInstant();
    }
}
