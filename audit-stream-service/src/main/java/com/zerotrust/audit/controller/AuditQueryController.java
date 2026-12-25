package com.zerotrust.audit.controller;

import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.zerotrust.audit.service.TenantHashChainService;
import com.zerotrust.common.event.SecurityEvent;
import org.springframework.http.ResponseEntity;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.sql.Timestamp;
import java.util.List;
import java.util.Map;
import java.util.UUID;

@RestController
@RequestMapping("/api/v1/audit")
public class AuditQueryController {

    private final JdbcTemplate jdbcTemplate;
    private final TenantHashChainService hashChainService;
    private final ObjectMapper objectMapper;

    public AuditQueryController(
            JdbcTemplate jdbcTemplate,
            TenantHashChainService hashChainService,
            ObjectMapper objectMapper
    ) {
        this.jdbcTemplate = jdbcTemplate;
        this.hashChainService = hashChainService;
        this.objectMapper = objectMapper;
    }

    @GetMapping("/events")
    @Transactional(readOnly = true)
    public ResponseEntity<List<Map<String, Object>>> listEvents(@AuthenticationPrincipal Jwt jwt) {
        String tenantId = tenantId(jwt);
        jdbcTemplate.queryForObject("SELECT set_config('app.current_tenant', ?, true)", String.class, tenantId);
        List<Map<String, Object>> events = jdbcTemplate.queryForList(
                """
                SELECT id, tenant_id, sequence_num, event_type, actor_sub, jti,
                       source_service, event_timestamp, payload::text AS payload_text, prev_hash, current_hash, sig_alg, signature
                FROM audit_events
                ORDER BY sequence_num DESC
                LIMIT 100
                """
        );
        for (Map<String, Object> row : events) {
            Object rawPayload = row.remove("payload_text");
            if (rawPayload instanceof String json && !json.isBlank()) {
                try {
                    row.put("payload", objectMapper.readValue(json, new TypeReference<Map<String, Object>>() {}));
                } catch (Exception ex) {
                    row.put("payload", Map.of("raw", json));
                }
            } else {
                row.put("payload", Map.of());
            }
        }
        return ResponseEntity.ok(events);
    }

    @GetMapping("/verify")
    @Transactional(readOnly = true)
    public ResponseEntity<Map<String, Object>> verifyChain(@AuthenticationPrincipal Jwt jwt) throws Exception {
        String tenantId = tenantId(jwt);
        jdbcTemplate.queryForObject("SELECT set_config('app.current_tenant', ?, true)", String.class, tenantId);
        List<Map<String, Object>> rows = jdbcTemplate.queryForList(
                """
                SELECT id, tenant_id, event_type, actor_sub, jti, source_service,
                       event_timestamp, payload::text AS payload_text, prev_hash, current_hash, signature
                FROM audit_events
                ORDER BY sequence_num ASC
                """
        );

        String expectedPrev = TenantHashChainService.GENESIS_HASH;
        int verified = 0;
        for (Map<String, Object> row : rows) {
            Map<String, Object> payload = objectMapper.readValue(
                    (String) row.get("payload_text"),
                    new TypeReference<>() {}
            );
            SecurityEvent event = new SecurityEvent(
                    (UUID) row.get("id"),
                    (String) row.get("tenant_id"),
                    (String) row.get("event_type"),
                    (String) row.get("actor_sub"),
                    (String) row.get("jti"),
                    (String) row.get("source_service"),
                    ((Timestamp) row.get("event_timestamp")).toInstant(),
                    payload
            );
            String storedPrev = (String) row.get("prev_hash");
            String storedCurr = (String) row.get("current_hash");
            String storedSig = (String) row.get("signature");
            if (!hashChainService.verifyLink(expectedPrev, storedPrev, storedCurr, storedSig, event)) {
                return ResponseEntity.ok(Map.of(
                        "valid", false,
                        "tenantId", tenantId,
                        "failedEventId", event.eventId().toString(),
                        "verifiedCount", verified
                ));
            }
            expectedPrev = storedCurr;
            verified++;
        }

        return ResponseEntity.ok(Map.of(
                "valid", true,
                "tenantId", tenantId,
                "verifiedCount", verified
        ));
    }

    private static String tenantId(Jwt jwt) {
        String tid = jwt.getClaimAsString("tenant_id");
        return (tid != null && !tid.isBlank()) ? tid : "default";
    }
}
