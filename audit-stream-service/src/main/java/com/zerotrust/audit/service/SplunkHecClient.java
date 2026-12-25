package com.zerotrust.audit.service;

import com.zerotrust.common.event.SecurityEvent;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.MediaType;
import org.springframework.stereotype.Service;
import org.springframework.web.client.RestClient;

import java.util.LinkedHashMap;
import java.util.Map;

/**
 * Forwards hash-chained audit events to Splunk HTTP Event Collector (HEC)
 * using the canonical snake_case schema matching PostgreSQL and SOC dashboards.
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

    public void sendEvent(SecurityEvent event, String prevHash, String currentHash, String sigAlg) {
        try {
            Map<String, Object> auditEvent = new LinkedHashMap<>();
            auditEvent.put("id", event.eventId().toString());
            auditEvent.put("tenant_id", event.tenantId());
            auditEvent.put("event_type", event.eventType());
            auditEvent.put("source_service", event.sourceService());
            auditEvent.put("actor_sub", event.actorSub());
            auditEvent.put("jti", event.jti() == null ? "" : event.jti());
            auditEvent.put("event_timestamp", event.timestamp().toString());
            auditEvent.put("prev_hash", prevHash);
            auditEvent.put("current_hash", currentHash);
            auditEvent.put("sig_alg", sigAlg);
            auditEvent.put("payload", event.payload());

            Map<String, Object> hecPayload = Map.of(
                    "time", event.timestamp().getEpochSecond(),
                    "index", "zerotrust",
                    "sourcetype", "zerotrust:audit",
                    "source", event.sourceService(),
                    "event", auditEvent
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
