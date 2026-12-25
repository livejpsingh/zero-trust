package com.zerotrust.audit.service;

import com.zerotrust.common.event.SecurityEvent;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.MediaType;
import org.springframework.stereotype.Service;
import org.springframework.web.client.RestClient;

import java.util.Map;

/**
 * Forwards hash-chained audit events to Splunk HTTP Event Collector (HEC).
 */
@Service
public class SplunkHecClient {

    private static final Logger log = LoggerFactory.getLogger(SplunkHecClient.class);

    private final RestClient restClient;
    private final String hecUrl;
    private final String hecToken;

    public SplunkHecClient(
            @Value("${zerotrust.splunk.hec-url}") String hecUrl,
            @Value("${zerotrust.splunk.hec-token}") String hecToken
    ) {
        this.restClient = RestClient.create();
        this.hecUrl = hecUrl;
        this.hecToken = hecToken;
    }

    public void sendEvent(SecurityEvent event, String currentHash) {
        try {
            Map<String, Object> hecPayload = Map.of(
                    "time", event.timestamp().getEpochSecond(),
                    "sourcetype", "zerotrust:audit",
                    "source", event.sourceService(),
                    "event", Map.of(
                            "eventId", event.eventId().toString(),
                            "tenantId", event.tenantId(),
                            "eventType", event.eventType(),
                            "actorSub", event.actorSub(),
                            "jti", event.jti() == null ? "" : event.jti(),
                            "currentHash", currentHash,
                            "payload", event.payload()
                    )
            );

            restClient.post()
                    .uri(hecUrl)
                    .header("Authorization", "Splunk " + hecToken)
                    .contentType(MediaType.APPLICATION_JSON)
                    .body(hecPayload)
                    .retrieve()
                    .toBodilessEntity();
        } catch (Exception ex) {
            log.warn("Splunk HEC delivery skipped/failed for event {}: {}", event.eventId(), ex.getMessage());
        }
    }
}
