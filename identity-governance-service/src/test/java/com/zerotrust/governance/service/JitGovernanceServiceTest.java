package com.zerotrust.governance.service;

import com.zerotrust.common.event.SecurityEvent;
import com.zerotrust.common.event.SecurityTopics;
import com.zerotrust.governance.model.JitRequest;
import io.micrometer.core.instrument.simple.SimpleMeterRegistry;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.core.RowMapper;
import org.springframework.kafka.core.KafkaTemplate;

import java.time.Instant;
import java.util.List;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

class JitGovernanceServiceTest {

    private JdbcTemplate jdbcTemplate;
    private KeycloakRoleSyncService keycloakRoleSyncService;
    private KafkaTemplate<String, SecurityEvent> kafkaTemplate;
    private SimpleMeterRegistry meterRegistry;
    private JitGovernanceService service;

    @BeforeEach
    @SuppressWarnings("unchecked")
    void setUp() {
        jdbcTemplate = mock(JdbcTemplate.class);
        keycloakRoleSyncService = mock(KeycloakRoleSyncService.class);
        kafkaTemplate = mock(KafkaTemplate.class);
        meterRegistry = new SimpleMeterRegistry();
        service = new JitGovernanceService(jdbcTemplate, keycloakRoleSyncService, kafkaTemplate, meterRegistry, 15);
    }

    @Test
    @SuppressWarnings("unchecked")
    void shouldApprovePendingRequestAndSyncKeycloakRole() {
        UUID reqId = UUID.randomUUID();
        JitRequest pending = new JitRequest(
                reqId, "tenant-alpha", "alice-sub", "alice",
                "JIT_ELEVATED", "Prod incident triage", "PENDING",
                null, Instant.now().minusSeconds(5), null, null
        );
        JitRequest approved = new JitRequest(
                reqId, "tenant-alpha", "alice-sub", "alice",
                "JIT_ELEVATED", "Prod incident triage", "APPROVED",
                "bob-sub", pending.requestedAt(), Instant.now(), Instant.now().plusSeconds(900)
        );

        when(jdbcTemplate.query(anyString(), any(RowMapper.class), eq(reqId)))
                .thenReturn(List.of(pending))
                .thenReturn(List.of(approved));

        JitRequest result = service.approveRequest("tenant-alpha", reqId, "bob-sub", 15L, "jti-bob");

        assertThat(result.status()).isEqualTo("APPROVED");
        verify(keycloakRoleSyncService).assignRealmRole("alice-sub", "JIT_ELEVATED");
        verify(kafkaTemplate).send(eq(SecurityTopics.SECURITY_EVENTS), eq("tenant-alpha"), any(SecurityEvent.class));
        assertThat(meterRegistry.get("jit_approval_latency_seconds").timer().count()).isEqualTo(1L);
    }
}
