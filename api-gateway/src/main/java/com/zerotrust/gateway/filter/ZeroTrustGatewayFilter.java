package com.zerotrust.gateway.filter;

import com.zerotrust.common.event.SecurityTopics;
import com.zerotrust.common.security.SecurityContext;
import com.zerotrust.common.security.SecurityContextHolder;
import com.zerotrust.gateway.service.SecurityEventPublisher;
import io.micrometer.core.instrument.Counter;
import io.micrometer.core.instrument.MeterRegistry;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.cloud.gateway.filter.GatewayFilterChain;
import org.springframework.cloud.gateway.filter.GlobalFilter;
import org.springframework.core.Ordered;
import org.springframework.data.domain.Range;
import org.springframework.data.redis.core.ReactiveStringRedisTemplate;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.server.reactive.ServerHttpRequest;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationToken;
import org.springframework.stereotype.Component;
import org.springframework.web.server.ServerWebExchange;
import reactor.core.publisher.Mono;

import java.time.Duration;
import java.time.Instant;
import java.util.Collection;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;

/**
 * Enforces Zero-Trust gateway policies on every authenticated request:
 * 1. Strips untrusted X-User-* and X-Tenant-* headers.
 * 2. Checks Redis for revoked:jti:{jti} -> immediate 401 Unauthorized.
 * 3. Enforces sliding-window rate limit on ratelimit:{tenantId}:{sub} (60s TTL).
 * 4. Propagates verified identity headers downstream.
 */
@Component
public class ZeroTrustGatewayFilter implements GlobalFilter, Ordered {

    private static final Duration RATE_LIMIT_WINDOW = Duration.ofSeconds(60);

    private final ReactiveStringRedisTemplate redisTemplate;
    private final SecurityEventPublisher eventPublisher;
    private final Counter revokedTokenHitsCounter;
    private final long maxRequestsPerMinute;

    public ZeroTrustGatewayFilter(
            ReactiveStringRedisTemplate redisTemplate,
            SecurityEventPublisher eventPublisher,
            MeterRegistry meterRegistry,
            @Value("${zerotrust.rate-limit.max-requests-per-minute:120}") long maxRequestsPerMinute
    ) {
        this.redisTemplate = redisTemplate;
        this.eventPublisher = eventPublisher;
        this.maxRequestsPerMinute = maxRequestsPerMinute;
        this.revokedTokenHitsCounter = Counter.builder("gateway_revoked_token_hits_total")
                .description("Total requests blocked at API Gateway due to revoked JTI")
                .register(meterRegistry);
    }

    @Override
    public int getOrder() {
        return Ordered.HIGHEST_PRECEDENCE + 10;
    }

    @Override
    public Mono<Void> filter(ServerWebExchange exchange, GatewayFilterChain chain) {
        ServerHttpRequest sanitizedRequest = stripUntrustedHeaders(exchange.getRequest());
        ServerWebExchange sanitizedExchange = exchange.mutate().request(sanitizedRequest).build();

        return sanitizedExchange.getPrincipal()
                .filter(JwtAuthenticationToken.class::isInstance)
                .cast(JwtAuthenticationToken.class)
                .flatMap(auth -> enforceZeroTrust(sanitizedExchange, chain, auth.getToken()).thenReturn(true))
                .switchIfEmpty(Mono.defer(() -> chain.filter(sanitizedExchange).thenReturn(false)))
                .then();
    }

    private Mono<Void> enforceZeroTrust(ServerWebExchange exchange, GatewayFilterChain chain, Jwt jwt) {
        String jti = jwt.getId() != null ? jwt.getId() : "missing-jti";
        String sub = jwt.getSubject() != null ? jwt.getSubject() : "unknown-sub";
        String tenantId = extractTenantId(jwt);
        Set<String> roles = extractRoles(jwt);

        SecurityContext ctx = new SecurityContext(tenantId, sub, jti, roles);

        String revokedKey = SecurityTopics.REVOKED_JTI_PREFIX + jti;
        return redisTemplate.hasKey(revokedKey)
                .flatMap(isRevoked -> {
                    if (Boolean.TRUE.equals(isRevoked)) {
                        revokedTokenHitsCounter.increment();
                        ScopedValue.where(SecurityContextHolder.CONTEXT, ctx).run(() ->
                                eventPublisher.publish(tenantId, "REVOKED_TOKEN_BLOCKED", sub, jti,
                                        Map.of("path", exchange.getRequest().getURI().getPath()))
                        );
                        exchange.getResponse().setStatusCode(HttpStatus.UNAUTHORIZED);
                        return exchange.getResponse().setComplete();
                    }
                    return checkSlidingWindowRateLimit(tenantId, sub)
                            .flatMap(allowed -> {
                                if (!allowed) {
                                    ScopedValue.where(SecurityContextHolder.CONTEXT, ctx).run(() ->
                                            eventPublisher.publish(tenantId, "RATE_LIMIT_EXCEEDED", sub, jti,
                                                    Map.of("path", exchange.getRequest().getURI().getPath()))
                                    );
                                    exchange.getResponse().setStatusCode(HttpStatus.TOO_MANY_REQUESTS);
                                    return exchange.getResponse().setComplete();
                                }
                                ServerHttpRequest enriched = exchange.getRequest().mutate()
                                        .header("X-Tenant-Id", tenantId)
                                        .header("X-User-Sub", sub)
                                        .header("X-Token-Jti", jti)
                                        .build();
                                return chain.filter(exchange.mutate().request(enriched).build());
                            });
                });
    }

    private Mono<Boolean> checkSlidingWindowRateLimit(String tenantId, String sub) {
        String key = SecurityTopics.RATE_LIMIT_PREFIX + tenantId + ":" + sub;
        long nowMillis = Instant.now().toEpochMilli();
        long windowStart = nowMillis - RATE_LIMIT_WINDOW.toMillis();
        String member = nowMillis + "-" + UUID.randomUUID();

        return redisTemplate.opsForZSet().removeRangeByScore(key, Range.closed(0.0, (double) windowStart))
                .then(redisTemplate.opsForZSet().add(key, member, nowMillis))
                .then(redisTemplate.expire(key, RATE_LIMIT_WINDOW))
                .then(redisTemplate.opsForZSet().size(key))
                .map(count -> count <= maxRequestsPerMinute);
    }

    /**
     * Strips any untrusted client-supplied X-User-* or X-Tenant-* headers.
     */
    static ServerHttpRequest stripUntrustedHeaders(ServerHttpRequest request) {
        HttpHeaders cleanHeaders = new HttpHeaders();
        request.getHeaders().forEach((name, values) -> {
            String lower = name.toLowerCase();
            if (!lower.startsWith("x-user-") && !lower.startsWith("x-tenant-")) {
                cleanHeaders.addAll(name, values);
            }
        });
        return request.mutate()
                .headers(h -> {
                    h.clear();
                    h.addAll(cleanHeaders);
                })
                .build();
    }

    private static String extractTenantId(Jwt jwt) {
        String tenantId = jwt.getClaimAsString("tenant_id");
        return (tenantId != null && !tenantId.isBlank()) ? tenantId : "default";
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
