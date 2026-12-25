package com.zerotrust.domain.filter;

import com.zerotrust.common.security.SecurityContext;
import com.zerotrust.common.security.SecurityContextHolder;
import jakarta.servlet.FilterChain;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationToken;

import java.time.Instant;
import java.util.List;
import java.util.concurrent.atomic.AtomicReference;

import static org.assertj.core.api.Assertions.assertThat;

class ScopedValueSecurityFilterTest {

    private final ScopedValueSecurityFilter filter = new ScopedValueSecurityFilter();

    @AfterEach
    void clearSecurityContext() {
        org.springframework.security.core.context.SecurityContextHolder.clearContext();
    }

    @Test
    void shouldBindScopedValueContextAndUnbindAfterRequest() throws Exception {
        Jwt jwt = Jwt.withTokenValue("tok")
                .header("alg", "RS256")
                .jti("jti-123")
                .subject("alice-sub")
                .claim("tenant_id", "tenant-alpha")
                .claim("roles", List.of("USER", "JIT_ELEVATED"))
                .issuedAt(Instant.now())
                .expiresAt(Instant.now().plusSeconds(300))
                .build();

        org.springframework.security.core.context.SecurityContextHolder.getContext()
                .setAuthentication(new JwtAuthenticationToken(jwt));

        AtomicReference<SecurityContext> observed = new AtomicReference<>();
        FilterChain chain = (req, res) -> observed.set(SecurityContextHolder.require());

        filter.doFilter(new MockHttpServletRequest(), new MockHttpServletResponse(), chain);

        assertThat(observed.get()).isNotNull();
        assertThat(observed.get().tenantId()).isEqualTo("tenant-alpha");
        assertThat(observed.get().actorSub()).isEqualTo("alice-sub");
        assertThat(observed.get().jti()).isEqualTo("jti-123");
        assertThat(observed.get().hasRole("JIT_ELEVATED")).isTrue();
        assertThat(SecurityContextHolder.current()).isEmpty();
    }
}
