package com.zerotrust.governance.controller;

import com.zerotrust.common.event.SecurityEvent;
import com.zerotrust.common.event.SecurityTopics;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.kafka.core.KafkaTemplate;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.time.Duration;
import java.time.Instant;
import java.util.Collection;
import java.util.List;
import java.util.Map;

@RestController
@RequestMapping("/api/v1/sessions")
public class SessionKillSwitchController {

    private final StringRedisTemplate redisTemplate;
    private final JdbcTemplate jdbcTemplate;
    private final KafkaTemplate<String, SecurityEvent> kafkaTemplate;

    public SessionKillSwitchController(
            StringRedisTemplate redisTemplate,
            JdbcTemplate jdbcTemplate,
            KafkaTemplate<String, SecurityEvent> kafkaTemplate
    ) {
        this.redisTemplate = redisTemplate;
        this.jdbcTemplate = jdbcTemplate;
        this.kafkaTemplate = kafkaTemplate;
    }

    public record RevokeSessionBody(String jti, String actorSub, String reason, Long ttlSeconds) {}

    @PostMapping("/revoke")
    @Transactional
    public ResponseEntity<?> revokeSession(
            @AuthenticationPrincipal Jwt jwt,
            @RequestBody RevokeSessionBody body
    ) {
        if (!hasRole(jwt, "SEC_ADMIN")) {
            return ResponseEntity.status(HttpStatus.FORBIDDEN)
                    .body(Map.of("error", "SEC_ADMIN role required"));
        }

        String tenantId = tenantId(jwt);
        long ttl = (body.ttlSeconds() != null && body.ttlSeconds() > 0) ? body.ttlSeconds() : 3600L;
        String key = SecurityTopics.REVOKED_JTI_PREFIX + body.jti();

        redisTemplate.opsForValue().set(key, "REVOKED_BY_" + jwt.getSubject(), Duration.ofSeconds(ttl));

        jdbcTemplate.queryForObject("SELECT set_config('app.current_tenant', ?, true)", String.class, tenantId);
        jdbcTemplate.update(
                """
                INSERT INTO revocation_logs (tenant_id, jti, actor_sub, reason, triggered_by, revoked_at, expires_at)
                VALUES (?, ?, ?, ?, ?, NOW(), NOW() + (? || ' seconds')::interval)
                """,
                tenantId, body.jti(), body.actorSub(), body.reason(), jwt.getSubject(), ttl
        );

        kafkaTemplate.send(
                SecurityTopics.SECURITY_EVENTS,
                tenantId,
                SecurityEvent.of(
                        tenantId,
                        "SESSION_MANUAL_REVOKED",
                        jwt.getSubject(),
                        body.jti(),
                        "identity-governance-service",
                        Map.of("targetActor", body.actorSub(), "reason", body.reason())
                )
        );

        return ResponseEntity.ok(Map.of(
                "status", "REVOKED",
                "jti", body.jti(),
                "tenantId", tenantId,
                "revokedAt", Instant.now().toString()
        ));
    }

    @GetMapping("/revocations")
    @Transactional(readOnly = true)
    public ResponseEntity<List<Map<String, Object>>> listRevocations(@AuthenticationPrincipal Jwt jwt) {
        String tenantId = tenantId(jwt);
        jdbcTemplate.queryForObject("SELECT set_config('app.current_tenant', ?, true)", String.class, tenantId);
        List<Map<String, Object>> rows = jdbcTemplate.queryForList(
                "SELECT id, tenant_id, jti, actor_sub, reason, triggered_by, revoked_at, expires_at " +
                "FROM revocation_logs ORDER BY revoked_at DESC LIMIT 50"
        );
        return ResponseEntity.ok(rows);
    }

    private static String tenantId(Jwt jwt) {
        String tid = jwt.getClaimAsString("tenant_id");
        return (tid != null && !tid.isBlank()) ? tid : "default";
    }

    private static boolean hasRole(Jwt jwt, String role) {
        Object roles = jwt.getClaim("roles");
        return roles instanceof Collection<?> col && col.contains(role);
    }
}
