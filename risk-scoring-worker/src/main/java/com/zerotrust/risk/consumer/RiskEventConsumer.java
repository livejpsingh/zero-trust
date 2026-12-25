package com.zerotrust.risk.consumer;

import com.zerotrust.common.event.SecurityEvent;
import com.zerotrust.common.event.SecurityTopics;
import com.zerotrust.risk.service.ForbiddenSpikeDetector;
import org.springframework.kafka.annotation.KafkaListener;
import org.springframework.stereotype.Component;

@Component
public class RiskEventConsumer {

    private final ForbiddenSpikeDetector spikeDetector;

    public RiskEventConsumer(ForbiddenSpikeDetector spikeDetector) {
        this.spikeDetector = spikeDetector;
    }

    @KafkaListener(topics = SecurityTopics.SECURITY_EVENTS, groupId = "risk-scoring-group")
    public void onSecurityEvent(SecurityEvent event) {
        spikeDetector.processEvent(event);
    }
}
