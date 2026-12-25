package com.zerotrust.domain.controller;

import com.zerotrust.common.event.SecurityEvent;
import com.zerotrust.common.event.SecurityTopics;
import com.zerotrust.common.security.SecurityContext;
import com.zerotrust.common.security.SecurityContextHolder;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.kafka.core.KafkaTemplate;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.time.Instant;
import java.util.Map;

@RestController
@RequestMapping("/api/v1/domain")
public class DomainController {

    private final KafkaTemplate<String, SecurityEvent> kafkaTemplate;
    private final boolean daprEnabled;

    public DomainController(
            KafkaTemplate<String, SecurityEvent> kafkaTemplate,
            @Value("${dapr.enabled:false}") boolean daprEnabled
    ) {
        this.kafkaTemplate = kafkaTemplate;
        this.daprEnabled = daprEnabled;
    }

    @GetMapping("/resource")
    public ResponseEntity<Map<String, Object>> getTenantResource() {
        SecurityContext ctx = SecurityContextHolder.require();

        kafkaTemplate.send(
                SecurityTopics.SECURITY_EVENTS,
                ctx.tenantId(),
                SecurityEvent.of(
                        ctx.tenantId(),
                        "API_ACCESS",
                        ctx.actorSub(),
                        ctx.jti(),
                        "protected-domain-service",
                        Map.of("endpoint", "/api/v1/domain/resource", "status", 200)
                )
        );

        return ResponseEntity.ok(Map.of(
                "tenantId", ctx.tenantId(),
                "actorSub", ctx.actorSub(),
                "jti", ctx.jti(),
                "roles", ctx.roles(),
                "daprMtlsEnabled", daprEnabled,
                "timestamp", Instant.now().toString()
        ));
    }

    @GetMapping("/admin-action")
    public ResponseEntity<Map<String, Object>> executePrivilegedAction() {
        SecurityContext ctx = SecurityContextHolder.require();
        boolean authorized = ctx.hasRole("JIT_ELEVATED") || ctx.hasRole("SEC_ADMIN");

        if (!authorized) {
            kafkaTemplate.send(
                    SecurityTopics.SECURITY_EVENTS,
                    ctx.tenantId(),
                    SecurityEvent.of(
                            ctx.tenantId(),
                            "ACCESS_DENIED",
                            ctx.actorSub(),
                            ctx.jti(),
                            "protected-domain-service",
                            Map.of(
                                    "endpoint", "/api/v1/domain/admin-action",
                                    "httpStatus", 403,
                                    "reason", "Missing JIT_ELEVATED or SEC_ADMIN role"
                            )
                    )
            );
            return ResponseEntity.status(HttpStatus.FORBIDDEN).body(Map.of(
                    "error", "Forbidden",
                    "message", "JIT_ELEVATED or SEC_ADMIN role required",
                    "tenantId", ctx.tenantId()
            ));
        }

        kafkaTemplate.send(
                SecurityTopics.SECURITY_EVENTS,
                ctx.tenantId(),
                SecurityEvent.of(
                        ctx.tenantId(),
                        "PRIVILEGED_ACTION_EXECUTED",
                        ctx.actorSub(),
                        ctx.jti(),
                        "protected-domain-service",
                        Map.of("endpoint", "/api/v1/domain/admin-action", "httpStatus", 200)
                )
        );

        return ResponseEntity.ok(Map.of(
                "status", "EXECUTED",
                "tenantId", ctx.tenantId(),
                "actorSub", ctx.actorSub(),
                "jti", ctx.jti()
        ));
    }
}
