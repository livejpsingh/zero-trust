package com.zerotrust.common.event;

import java.time.Instant;
import java.util.Map;
import java.util.UUID;

/**
 * Standardized Kafka event envelope published to {@link SecurityTopics#SECURITY_EVENTS}.
 */
public record SecurityEvent(
        UUID eventId,
        String tenantId,
        String eventType,
        String actorSub,
        String jti,
        String sourceService,
        Instant timestamp,
        Map<String, Object> payload
) {
    public static SecurityEvent of(
            String tenantId,
            String eventType,
            String actorSub,
            String jti,
            String sourceService,
            Map<String, Object> payload
    ) {
        return new SecurityEvent(
                UUID.randomUUID(),
                tenantId,
                eventType,
                actorSub,
                jti,
                sourceService,
                Instant.now(),
                payload == null ? Map.of() : Map.copyOf(payload)
        );
    }
}
