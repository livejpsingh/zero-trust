package com.zerotrust.gateway.filter;

import com.zerotrust.common.event.SecurityTopics;
import com.zerotrust.gateway.service.SecurityEventPublisher;
import io.micrometer.core.instrument.simple.SimpleMeterRegistry;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.cloud.gateway.filter.GatewayFilterChain;
import org.springframework.data.domain.Range;
import org.springframework.data.redis.core.ReactiveStringRedisTemplate;
import org.springframework.data.redis.core.ReactiveZSetOperations;
import org.springframework.http.HttpStatus;
import org.springframework.mock.http.server.reactive.MockServerHttpRequest;
import org.springframework.mock.web.server.MockServerWebExchange;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationToken;
import org.springframework.web.server.ServerWebExchange;
import reactor.core.publisher.Mono;
import reactor.test.StepVerifier;

import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.concurrent.atomic.AtomicReference;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyDouble;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

class ZeroTrustGatewayFilterTest {

    private ReactiveStringRedisTemplate redisTemplate;
    private ReactiveZSetOperations<String, String> zSetOps;
    private SecurityEventPublisher eventPublisher;
    private SimpleMeterRegistry meterRegistry;
    private ZeroTrustGatewayFilter filter;

    @BeforeEach
    @SuppressWarnings("unchecked")
    void setUp() {
        redisTemplate = mock(ReactiveStringRedisTemplate.class);
        zSetOps = mock(ReactiveZSetOperations.class);
        eventPublisher = mock(SecurityEventPublisher.class);
        meterRegistry = new SimpleMeterRegistry();

        when(redisTemplate.opsForZSet()).thenReturn(zSetOps);
        when(zSetOps.removeRangeByScore(anyString(), any(Range.class))).thenReturn(Mono.just(0L));
        when(zSetOps.add(anyString(), anyString(), anyDouble())).thenReturn(Mono.just(true));
        when(redisTemplate.expire(anyString(), any(Duration.class))).thenReturn(Mono.just(true));

        filter = new ZeroTrustGatewayFilter(redisTemplate, eventPublisher, meterRegistry, 5);
    }

    @Test
    void shouldReturn401AndIncrementMetricWhenJtiIsRevoked() {
        Jwt jwt = sampleJwt("jti-revoked-1", "alice", "tenant-alpha");
        when(redisTemplate.hasKey(SecurityTopics.REVOKED_JTI_PREFIX + "jti-revoked-1")).thenReturn(Mono.just(true));

        MockServerWebExchange exchange = MockServerWebExchange.from(
                MockServerHttpRequest.get("/api/v1/domain/resource").build()
        );
        ServerWebExchange authed = exchange.mutate()
                .principal(Mono.just(new JwtAuthenticationToken(jwt)))
                .build();

        GatewayFilterChain chain = mock(GatewayFilterChain.class);

        StepVerifier.create(filter.filter(authed, chain))
                .verifyComplete();

        assertThat(exchange.getResponse().getStatusCode()).isEqualTo(HttpStatus.UNAUTHORIZED);
        assertThat(meterRegistry.get("gateway_revoked_token_hits_total").counter().count()).isEqualTo(1.0);
        verify(chain, never()).filter(any());
        verify(eventPublisher).publish(anyString(), anyString(), anyString(), anyString(), any());
    }

    @Test
    void shouldReturn429WhenRateLimitExceeded() {
        Jwt jwt = sampleJwt("jti-ok-2", "alice", "tenant-alpha");
        when(redisTemplate.hasKey(SecurityTopics.REVOKED_JTI_PREFIX + "jti-ok-2")).thenReturn(Mono.just(false));
        when(zSetOps.size(SecurityTopics.RATE_LIMIT_PREFIX + "tenant-alpha:alice")).thenReturn(Mono.just(6L));

        MockServerWebExchange exchange = MockServerWebExchange.from(
                MockServerHttpRequest.get("/api/v1/domain/resource").build()
        );
        ServerWebExchange authed = exchange.mutate()
                .principal(Mono.just(new JwtAuthenticationToken(jwt)))
                .build();

        GatewayFilterChain chain = mock(GatewayFilterChain.class);

        StepVerifier.create(filter.filter(authed, chain))
                .verifyComplete();

        assertThat(exchange.getResponse().getStatusCode()).isEqualTo(HttpStatus.TOO_MANY_REQUESTS);
        verify(chain, never()).filter(any());
    }

    @Test
    void shouldStripUntrustedHeadersAndInjectVerifiedContext() {
        Jwt jwt = sampleJwt("jti-valid-3", "alice", "tenant-alpha");
        when(redisTemplate.hasKey(SecurityTopics.REVOKED_JTI_PREFIX + "jti-valid-3")).thenReturn(Mono.just(false));
        when(zSetOps.size(SecurityTopics.RATE_LIMIT_PREFIX + "tenant-alpha:alice")).thenReturn(Mono.just(1L));

        MockServerWebExchange exchange = MockServerWebExchange.from(
                MockServerHttpRequest.get("/api/v1/domain/resource")
                        .header("X-User-Sub", "spoofed-admin")
                        .header("X-User-Role", "SEC_ADMIN")
                        .header("X-Tenant-Id", "spoofed-tenant")
                        .header("X-Custom-Safe", "keep-me")
                        .build()
        );
        ServerWebExchange authed = exchange.mutate()
                .principal(Mono.just(new JwtAuthenticationToken(jwt)))
                .build();

        AtomicReference<ServerWebExchange> forwarded = new AtomicReference<>();
        GatewayFilterChain chain = ex -> {
            forwarded.set(ex);
            return Mono.empty();
        };

        StepVerifier.create(filter.filter(authed, chain))
                .verifyComplete();

        ServerWebExchange downstream = forwarded.get();
        assertThat(downstream).isNotNull();
        assertThat(downstream.getRequest().getHeaders().getFirst("X-Tenant-Id")).isEqualTo("tenant-alpha");
        assertThat(downstream.getRequest().getHeaders().getFirst("X-User-Sub")).isEqualTo("alice");
        assertThat(downstream.getRequest().getHeaders().getFirst("X-Token-Jti")).isEqualTo("jti-valid-3");
        assertThat(downstream.getRequest().getHeaders().getFirst("X-User-Role")).isNull();
        assertThat(downstream.getRequest().getHeaders().getFirst("X-Custom-Safe")).isEqualTo("keep-me");
    }

    private static Jwt sampleJwt(String jti, String sub, String tenantId) {
        return Jwt.withTokenValue("mock-token")
                .header("alg", "RS256")
                .jti(jti)
                .subject(sub)
                .claim("tenant_id", tenantId)
                .claim("roles", List.of("USER"))
                .issuedAt(Instant.now())
                .expiresAt(Instant.now().plusSeconds(300))
                .build();
    }
}
