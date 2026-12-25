package com.zerotrust.domain.controller;

import com.zerotrust.common.event.SecurityEvent;
import com.zerotrust.common.event.SecurityTopics;
import com.zerotrust.common.security.SecurityContext;
import com.zerotrust.common.security.SecurityContextHolder;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.kafka.core.KafkaTemplate;

import java.util.Map;
import java.util.Set;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;

class DomainControllerTest {

    @Test
    @SuppressWarnings("unchecked")
    void shouldReturn403AndEmitAccessDeniedEventWhenMissingElevatedRole() throws Exception {
        KafkaTemplate<String, SecurityEvent> kafkaTemplate = mock(KafkaTemplate.class);
        DomainController controller = new DomainController(kafkaTemplate, true);

        SecurityContext ctx = new SecurityContext("tenant-alpha", "alice", "jti-999", Set.of("USER"));

        ResponseEntity<Map<String, Object>> response = ScopedValue.where(SecurityContextHolder.CONTEXT, ctx)
                .call(controller::executePrivilegedAction);

        assertThat(response.getStatusCode()).isEqualTo(HttpStatus.FORBIDDEN);

        ArgumentCaptor<SecurityEvent> eventCaptor = ArgumentCaptor.forClass(SecurityEvent.class);
        verify(kafkaTemplate).send(eq(SecurityTopics.SECURITY_EVENTS), eq("tenant-alpha"), eventCaptor.capture());
        assertThat(eventCaptor.getValue().eventType()).isEqualTo("ACCESS_DENIED");
        assertThat(eventCaptor.getValue().jti()).isEqualTo("jti-999");
    }

    @Test
    @SuppressWarnings("unchecked")
    void shouldExecutePrivilegedActionWhenJitElevatedRolePresent() throws Exception {
        KafkaTemplate<String, SecurityEvent> kafkaTemplate = mock(KafkaTemplate.class);
        DomainController controller = new DomainController(kafkaTemplate, true);

        SecurityContext ctx = new SecurityContext("tenant-alpha", "alice", "jti-1000", Set.of("USER", "JIT_ELEVATED"));

        ResponseEntity<Map<String, Object>> response = ScopedValue.where(SecurityContextHolder.CONTEXT, ctx)
                .call(controller::executePrivilegedAction);

        assertThat(response.getStatusCode()).isEqualTo(HttpStatus.OK);
        assertThat(response.getBody()).containsEntry("status", "EXECUTED");
    }
}
