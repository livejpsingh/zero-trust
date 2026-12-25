package com.zerotrust.risk.service;

import com.zerotrust.common.event.SecurityEvent;
import com.zerotrust.common.event.SecurityTopics;
import org.junit.jupiter.api.Test;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.data.redis.core.ValueOperations;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.kafka.core.KafkaTemplate;

import java.time.Duration;
import java.time.Instant;
import java.util.Map;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

class ForbiddenSpikeDetectorTest {

    @Test
    @SuppressWarnings("unchecked")
    void shouldRevokeJtiOnFifth403WithinTenSeconds() {
        StringRedisTemplate redisTemplate = mock(StringRedisTemplate.class);
        ValueOperations<String, String> valueOps = mock(ValueOperations.class);
        when(redisTemplate.opsForValue()).thenReturn(valueOps);

        JdbcTemplate jdbcTemplate = mock(JdbcTemplate.class);
        KafkaTemplate<String, SecurityEvent> kafkaTemplate = mock(KafkaTemplate.class);

        ForbiddenSpikeDetector detector = new ForbiddenSpikeDetector(
                redisTemplate, jdbcTemplate, kafkaTemplate, 5, 10, 3600
        );

        Instant base = Instant.now();
        for (int i = 0; i < 4; i++) {
            boolean triggered = detector.processEvent(deniedEvent("jti-spike-1", base.plusSeconds(i)));
            assertThat(triggered).isFalse();
        }
        verify(valueOps, never()).set(any(), any(), any(Duration.class));

        boolean fifthTriggered = detector.processEvent(deniedEvent("jti-spike-1", base.plusSeconds(4)));
        assertThat(fifthTriggered).isTrue();
        verify(valueOps).set(
                eq(SecurityTopics.REVOKED_JTI_PREFIX + "jti-spike-1"),
                eq("AUTO_REVOKED_403_SPIKE"),
                eq(Duration.ofSeconds(3600))
        );
    }

    private static SecurityEvent deniedEvent(String jti, Instant ts) {
        return new SecurityEvent(
                UUID.randomUUID(),
                "tenant-alpha",
                "ACCESS_DENIED",
                "alice",
                jti,
                "protected-domain-service",
                ts,
                Map.of("httpStatus", 403)
        );
    }
}
