package com.zerotrust.gateway.security;

import com.zerotrust.gateway.service.SecurityEventPublisher;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.MediaType;
import org.springframework.security.authorization.AuthorizationDecision;
import org.springframework.security.authorization.ReactiveAuthorizationManager;
import org.springframework.security.core.Authentication;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationToken;
import org.springframework.security.web.server.authorization.AuthorizationContext;
import org.springframework.stereotype.Component;
import org.springframework.web.reactive.function.client.WebClient;
import reactor.core.publisher.Mono;

import java.util.Collection;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Externalizes Zero Trust RBAC/ABAC policy decisions to Open Policy Agent (OPA)
 * over HTTP (/v1/data/zerotrust/allow). Fails closed on OPA errors and emits
 * ACCESS_DENIED events to Kafka for 403 spike detection.
 */
@Component
public class OPAAuthorizationManager implements ReactiveAuthorizationManager<AuthorizationContext> {

    private static final Logger log = LoggerFactory.getLogger(OPAAuthorizationManager.class);

    public record OpaResponse(Boolean result) {}

    private final WebClient webClient;
    private final String opaUrl;
    private final SecurityEventPublisher eventPublisher;

    public OPAAuthorizationManager(
            WebClient.Builder webClientBuilder,
            @Value("${zerotrust.opa.url:http://localhost:8181/v1/data/zerotrust/allow}") String opaUrl,
            SecurityEventPublisher eventPublisher
    ) {
        this.webClient = webClientBuilder.build();
        this.opaUrl = opaUrl;
        this.eventPublisher = eventPublisher;
    }

    @Override
    public Mono<AuthorizationDecision> check(Mono<Authentication> authentication, AuthorizationContext context) {
        return authentication
                .filter(JwtAuthenticationToken.class::isInstance)
                .cast(JwtAuthenticationToken.class)
                .flatMap(jwtAuth -> evaluatePolicy(jwtAuth.getToken(), context))
                .defaultIfEmpty(new AuthorizationDecision(false));
    }

    private Mono<AuthorizationDecision> evaluatePolicy(Jwt jwt, AuthorizationContext context) {
        String tenantId = jwt.getClaimAsString("tenant_id");
        if (tenantId == null || tenantId.isBlank()) {
            tenantId = "default";
        }
        String sub = jwt.getSubject() != null ? jwt.getSubject() : "unknown-sub";
        String jti = jwt.getId() != null ? jwt.getId() : "missing-jti";
        Set<String> roles = extractRoles(jwt);

        String path = context.getExchange().getRequest().getURI().getPath();
        String method = context.getExchange().getRequest().getMethod().name();

        Map<String, Object> opaInput = Map.of(
                "input", Map.of(
                        "tenantId", tenantId,
                        "actorSub", sub,
                        "jti", jti,
                        "roles", roles,
                        "path", path,
                        "method", method
                )
        );

        String effectiveTenant = tenantId;
        return webClient.post()
                .uri(opaUrl)
                .contentType(MediaType.APPLICATION_JSON)
                .bodyValue(opaInput)
                .retrieve()
                .bodyToMono(OpaResponse.class)
                .map(resp -> Boolean.TRUE.equals(resp.result()))
                .onErrorResume(ex -> {
                    log.warn("OPA policy evaluation failed (failing closed) for {} {}: {}", method, path, ex.getMessage());
                    return Mono.just(false);
                })
                .map(allowed -> {
                    if (!allowed) {
                        eventPublisher.publish(
                                effectiveTenant,
                                "ACCESS_DENIED",
                                sub,
                                jti,
                                Map.of("path", path, "method", method, "httpStatus", 403, "policy", "opa")
                        );
                    }
                    return new AuthorizationDecision(allowed);
                });
    }

    private static Set<String> extractRoles(Jwt jwt) {
        Set<String> roles = new HashSet<>();
        Object rolesClaim = jwt.getClaim("roles");
        if (rolesClaim instanceof Collection<?> col) {
            col.forEach(r -> roles.add(String.valueOf(r)));
        }
        Object realmAccess = jwt.getClaim("realm_access");
        if (realmAccess instanceof Map<?, ?> map && map.get("roles") instanceof List<?> list) {
            list.forEach(r -> roles.add(String.valueOf(r)));
        }
        return Set.copyOf(roles);
    }
}
