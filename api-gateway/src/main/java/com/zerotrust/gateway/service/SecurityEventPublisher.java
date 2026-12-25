package com.zerotrust.gateway.service;

import com.zerotrust.common.event.SecurityEvent;
import com.zerotrust.common.event.SecurityTopics;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.kafka.core.KafkaTemplate;
import org.springframework.stereotype.Service;

import java.util.Map;

@Service
public class SecurityEventPublisher {

    private static final Logger log = LoggerFactory.getLogger(SecurityEventPublisher.class);
    private final KafkaTemplate<String, SecurityEvent> kafkaTemplate;

    public SecurityEventPublisher(KafkaTemplate<String, SecurityEvent> kafkaTemplate) {
        this.kafkaTemplate = kafkaTemplate;
    }

    public void publish(String tenantId, String eventType, String actorSub, String jti, Map<String, Object> payload) {
        SecurityEvent event = SecurityEvent.of(
                tenantId,
                eventType,
                actorSub,
                jti,
                "api-gateway",
                payload
        );
        kafkaTemplate.send(SecurityTopics.SECURITY_EVENTS, tenantId, event)
                .whenComplete((res, ex) -> {
                    if (ex != null) {
                        log.warn("Failed to publish security event {} for tenant {}", eventType, tenantId, ex);
                    }
                });
    }
}
