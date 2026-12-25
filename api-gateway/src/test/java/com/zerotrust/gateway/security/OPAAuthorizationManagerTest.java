package com.zerotrust.gateway.security;

import com.zerotrust.gateway.service.SecurityEventPublisher;
import org.junit.jupiter.api.Test;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.mock.http.server.reactive.MockServerHttpRequest;
import org.springframework.mock.web.server.MockServerWebExchange;
import org.springframework.security.authorization.AuthorizationDecision;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationToken;
import org.springframework.security.web.server.authorization.AuthorizationContext;
import org.springframework.web.reactive.function.client.ClientResponse;
import org.springframework.web.reactive.function.client.ExchangeFunction;
import org.springframework.web.reactive.function.client.WebClient;
import reactor.core.publisher.Mono;
import reactor.test.StepVerifier;

import java.time.Instant;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;

class OPAAuthorizationManagerTest {

    @Test
    void shouldGrantDecisionWhenOpaReturnsTrue() {
        ExchangeFunction exchangeFn = req -> Mono.just(
                ClientResponse.create(HttpStatus.OK)
                        .header(HttpHeaders.CONTENT_TYPE, MediaType.APPLICATION_JSON_VALUE)
                        .body("{\"result\":true}")
                        .build()
        );
        SecurityEventPublisher publisher = mock(SecurityEventPublisher.class);
        OPAAuthorizationManager manager = new OPAAuthorizationManager(
                WebClient.builder().exchangeFunction(exchangeFn),
                "http://localhost:8181/v1/data/zerotrust/allow",
                publisher
        );

        AuthorizationContext ctx = new AuthorizationContext(
                MockServerWebExchange.from(MockServerHttpRequest.get("/api/v1/domain/resource").build())
        );

        StepVerifier.create(manager.check(Mono.just(new JwtAuthenticationToken(sampleJwt())), ctx))
                .assertNext(decision -> assertThat(decision.isGranted()).isTrue())
                .verifyComplete();
    }

    @Test
    void shouldDenyAndEmitAccessDeniedEventWhenOpaReturnsFalse() {
        ExchangeFunction exchangeFn = req -> Mono.just(
                ClientResponse.create(HttpStatus.OK)
                        .header(HttpHeaders.CONTENT_TYPE, MediaType.APPLICATION_JSON_VALUE)
                        .body("{\"result\":false}")
                        .build()
        );
        SecurityEventPublisher publisher = mock(SecurityEventPublisher.class);
        OPAAuthorizationManager manager = new OPAAuthorizationManager(
                WebClient.builder().exchangeFunction(exchangeFn),
                "http://localhost:8181/v1/data/zerotrust/allow",
                publisher
        );

        AuthorizationContext ctx = new AuthorizationContext(
                MockServerWebExchange.from(MockServerHttpRequest.get("/api/v1/domain/admin-action").build())
        );

        StepVerifier.create(manager.check(Mono.just(new JwtAuthenticationToken(sampleJwt())), ctx))
                .assertNext(decision -> assertThat(decision).isEqualTo(new AuthorizationDecision(false)))
                .verifyComplete();

        verify(publisher).publish(eq("tenant-alpha"), eq("ACCESS_DENIED"), eq("alice"), eq("jti-1"), any());
    }

    private static Jwt sampleJwt() {
        return Jwt.withTokenValue("tok")
                .header("alg", "RS256")
                .jti("jti-1")
                .subject("alice")
                .claim("tenant_id", "tenant-alpha")
                .claim("roles", List.of("USER"))
                .issuedAt(Instant.now())
                .expiresAt(Instant.now().plusSeconds(300))
                .build();
    }
}
