package com.zerotrust.audit.consumer;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.zerotrust.audit.service.SplunkHecClient;
import com.zerotrust.audit.service.TenantHashChainService;
import com.zerotrust.common.event.SecurityEvent;
import com.zerotrust.common.event.SecurityTopics;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.kafka.annotation.KafkaListener;
import org.springframework.stereotype.Component;
import org.springframework.transaction.annotation.Transactional;

import java.sql.Timestamp;
import java.time.temporal.ChronoUnit;
import java.util.List;

@Component
public class AuditEventConsumer {

    private static final Logger log = LoggerFactory.getLogger(AuditEventConsumer.class);

    private final JdbcTemplate jdbcTemplate;
    private final TenantHashChainService hashChainService;
    private final SplunkHecClient splunkHecClient;
    private final ObjectMapper objectMapper;

    public AuditEventConsumer(
            JdbcTemplate jdbcTemplate,
            TenantHashChainService hashChainService,
            SplunkHecClient splunkHecClient,
            ObjectMapper objectMapper
    ) {
        this.jdbcTemplate = jdbcTemplate;
        this.hashChainService = hashChainService;
        this.splunkHecClient = splunkHecClient;
        this.objectMapper = objectMapper;
    }

    @KafkaListener(topics = SecurityTopics.SECURITY_EVENTS, groupId = "audit-stream-group")
    @Transactional
    public void onSecurityEvent(SecurityEvent event) throws Exception {
        jdbcTemplate.queryForObject(
                "SELECT set_config('app.current_tenant', ?, true)",
                String.class,
                event.tenantId()
        );

        List<String> lastHashes = jdbcTemplate.queryForList(
                "SELECT current_hash FROM audit_events ORDER BY sequence_num DESC LIMIT 1",
                String.class
        );
        String prevHash = lastHashes.isEmpty() ? TenantHashChainService.GENESIS_HASH : lastHashes.getFirst();
        String currentHash = hashChainService.computeHash(prevHash, event);
        String signature = hashChainService.signHash(currentHash);
        String sigAlg = hashChainService.signatureAlgorithm();
        String payloadJson = objectMapper.writeValueAsString(event.payload());

        jdbcTemplate.update(
                """
                INSERT INTO audit_events (
                    id, tenant_id, event_type, actor_sub, jti, source_service,
                    event_timestamp, payload, prev_hash, current_hash, sig_alg, signature
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?::jsonb, ?, ?, ?, ?)
                ON CONFLICT (id) DO NOTHING
                """,
                event.eventId(),
                event.tenantId(),
                event.eventType(),
                event.actorSub(),
                event.jti(),
                event.sourceService(),
                Timestamp.from(event.timestamp().truncatedTo(ChronoUnit.MICROS)),
                payloadJson,
                prevHash,
                currentHash,
                sigAlg,
                signature
        );

        log.debug("Persisted hash-chained audit event {} for tenant {}", event.eventId(), event.tenantId());
        splunkHecClient.sendEvent(event, prevHash, currentHash, sigAlg);
    }
}
