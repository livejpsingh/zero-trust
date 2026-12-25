package com.zerotrust.risk.service;

import com.zerotrust.common.event.SecurityEvent;
import com.zerotrust.common.event.SecurityTopics;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.kafka.core.KafkaTemplate;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Duration;
import java.time.Instant;
import java.util.ArrayDeque;
import java.util.Deque;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Sliding-window anomaly detector: revokes a token's JTI in Redis when
 * 5x 403 (ACCESS_DENIED) events occur within a 10-second window.
 */
@Service
public class ForbiddenSpikeDetector {

    private static final Logger log = LoggerFactory.getLogger(ForbiddenSpikeDetector.class);

    private final StringRedisTemplate redisTemplate;
    private final JdbcTemplate jdbcTemplate;
    private final KafkaTemplate<String, SecurityEvent> kafkaTemplate;
    private final int threshold;
    private final Duration window;
    private final Duration revocationTtl;
    private final ConcurrentHashMap<String, Deque<Instant>> windows = new ConcurrentHashMap<>();

    public ForbiddenSpikeDetector(
            StringRedisTemplate redisTemplate,
            JdbcTemplate jdbcTemplate,
            KafkaTemplate<String, SecurityEvent> kafkaTemplate,
            @Value("${zerotrust.risk.forbidden-threshold:5}") int threshold,
            @Value("${zerotrust.risk.window-seconds:10}") long windowSeconds,
            @Value("${zerotrust.risk.revocation-ttl-seconds:3600}") long revocationTtlSeconds
    ) {
        this.redisTemplate = redisTemplate;
        this.jdbcTemplate = jdbcTemplate;
        this.kafkaTemplate = kafkaTemplate;
        this.threshold = threshold;
        this.window = Duration.ofSeconds(windowSeconds);
        this.revocationTtl = Duration.ofSeconds(revocationTtlSeconds);
    }

    @Transactional
    public boolean processEvent(SecurityEvent event) {
        if (!"ACCESS_DENIED".equals(event.eventType()) || event.jti() == null || event.jti().isBlank()) {
            return false;
        }

        String bucketKey = event.tenantId() + ":" + event.jti();
        Instant now = event.timestamp() != null ? event.timestamp() : Instant.now();
        Instant cutoff = now.minus(window);

        Deque<Instant> timestamps = windows.computeIfAbsent(bucketKey, _ -> new ArrayDeque<>());
        boolean triggered;
        synchronized (timestamps) {
            while (!timestamps.isEmpty() && timestamps.peekFirst().isBefore(cutoff)) {
                timestamps.pollFirst();
            }
            timestamps.addLast(now);
            triggered = timestamps.size() >= threshold;
            if (triggered) {
                timestamps.clear();
            }
        }

        if (triggered) {
            revokeSession(event);
            return true;
        }
        return false;
    }

    private void revokeSession(SecurityEvent event) {
        String redisKey = SecurityTopics.REVOKED_JTI_PREFIX + event.jti();
        redisTemplate.opsForValue().set(redisKey, "AUTO_REVOKED_403_SPIKE", revocationTtl);

        jdbcTemplate.queryForObject("SELECT set_config('app.current_tenant', ?, true)", String.class, event.tenantId());
        jdbcTemplate.update(
                """
                INSERT INTO revocation_logs (tenant_id, jti, actor_sub, reason, triggered_by, revoked_at, expires_at)
                VALUES (?, ?, ?, ?, 'risk-scoring-worker', NOW(), NOW() + (? || ' seconds')::interval)
                """,
                event.tenantId(),
                event.jti(),
                event.actorSub(),
                "Automated revocation: 5x 403 ACCESS_DENIED within 10s",
                revocationTtl.toSeconds()
        );

        kafkaTemplate.send(
                SecurityTopics.SECURITY_EVENTS,
                event.tenantId(),
                SecurityEvent.of(
                        event.tenantId(),
                        "SESSION_AUTO_REVOKED",
                        event.actorSub(),
                        event.jti(),
                        "risk-scoring-worker",
                        Map.of("reason", "5x 403 spike in 10s")
                )
        );
        log.warn("Auto-revoked JTI {} for tenant {} actor {} due to 403 spike",
                event.jti(), event.tenantId(), event.actorSub());
    }
}
