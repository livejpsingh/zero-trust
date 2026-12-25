package com.zerotrust.governance.controller;

import com.zerotrust.governance.model.JitRequest;
import com.zerotrust.governance.service.JitGovernanceService;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.Collection;
import java.util.List;
import java.util.Map;
import java.util.UUID;

@RestController
@RequestMapping("/api/v1/jit/requests")
public class JitController {

    private final JitGovernanceService jitService;

    public JitController(JitGovernanceService jitService) {
        this.jitService = jitService;
    }

    public record CreateJitRequestBody(String targetRole, String justification) {}

    public record ApproveJitRequestBody(Long ttlMinutes) {}

    @PostMapping
    public ResponseEntity<JitRequest> submitRequest(
            @AuthenticationPrincipal Jwt jwt,
            @RequestBody CreateJitRequestBody body
    ) {
        String tenantId = tenantId(jwt);
        String name = jwt.getClaimAsString("preferred_username");
        JitRequest created = jitService.createRequest(
                tenantId,
                jwt.getSubject(),
                name != null ? name : jwt.getSubject(),
                body.targetRole(),
                body.justification(),
                jwt.getId()
        );
        return ResponseEntity.status(HttpStatus.CREATED).body(created);
    }

    @GetMapping
    public ResponseEntity<List<JitRequest>> listRequests(@AuthenticationPrincipal Jwt jwt) {
        return ResponseEntity.ok(jitService.listRequests(tenantId(jwt)));
    }

    @PostMapping("/{id}/approve")
    public ResponseEntity<?> approve(
            @AuthenticationPrincipal Jwt jwt,
            @PathVariable UUID id,
            @RequestBody(required = false) ApproveJitRequestBody body
    ) {
        if (!hasAnyRole(jwt, "APPROVER", "SEC_ADMIN")) {
            return ResponseEntity.status(HttpStatus.FORBIDDEN)
                    .body(Map.of("error", "APPROVER or SEC_ADMIN role required"));
        }
        Long ttl = body != null ? body.ttlMinutes() : null;
        return ResponseEntity.ok(jitService.approveRequest(tenantId(jwt), id, jwt.getSubject(), ttl, jwt.getId()));
    }

    @PostMapping("/{id}/deny")
    public ResponseEntity<?> deny(
            @AuthenticationPrincipal Jwt jwt,
            @PathVariable UUID id
    ) {
        if (!hasAnyRole(jwt, "APPROVER", "SEC_ADMIN")) {
            return ResponseEntity.status(HttpStatus.FORBIDDEN)
                    .body(Map.of("error", "APPROVER or SEC_ADMIN role required"));
        }
        return ResponseEntity.ok(jitService.denyRequest(tenantId(jwt), id, jwt.getSubject(), jwt.getId()));
    }

    private static String tenantId(Jwt jwt) {
        String tid = jwt.getClaimAsString("tenant_id");
        return (tid != null && !tid.isBlank()) ? tid : "default";
    }

    private static boolean hasAnyRole(Jwt jwt, String... required) {
        Object roles = jwt.getClaim("roles");
        if (roles instanceof Collection<?> col) {
            for (String r : required) {
                if (col.contains(r)) {
                    return true;
                }
            }
        }
        return false;
    }
}
