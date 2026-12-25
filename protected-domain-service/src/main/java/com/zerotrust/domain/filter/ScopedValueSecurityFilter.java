package com.zerotrust.domain.filter;

import com.zerotrust.common.security.SecurityContext;
import com.zerotrust.common.security.SecurityContextHolder;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.security.core.Authentication;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationToken;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;
import java.util.Collection;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Binds verified JWT claims into JDK 25 {@link ScopedValue} ({@link SecurityContextHolder#CONTEXT})
 * for the duration of the downstream request execution.
 */
@Component
public class ScopedValueSecurityFilter extends OncePerRequestFilter {

    @Override
    protected void doFilterInternal(
            HttpServletRequest request,
            HttpServletResponse response,
            FilterChain filterChain
    ) throws ServletException, IOException {
        Authentication auth = org.springframework.security.core.context.SecurityContextHolder.getContext().getAuthentication();
        if (auth instanceof JwtAuthenticationToken jwtAuth) {
            SecurityContext ctx = fromJwt(jwtAuth.getToken());
            try {
                ScopedValue.where(SecurityContextHolder.CONTEXT, ctx).call(() -> {
                    filterChain.doFilter(request, response);
                    return null;
                });
            } catch (ServletException | IOException | RuntimeException e) {
                throw e;
            } catch (Exception e) {
                throw new ServletException("ScopedValue execution failed", e);
            }
            return;
        }
        filterChain.doFilter(request, response);
    }

    private static SecurityContext fromJwt(Jwt jwt) {
        String tenantId = jwt.getClaimAsString("tenant_id");
        if (tenantId == null || tenantId.isBlank()) {
            tenantId = "default";
        }
        String sub = jwt.getSubject() != null ? jwt.getSubject() : "unknown-sub";
        String jti = jwt.getId() != null ? jwt.getId() : "missing-jti";

        Set<String> roles = new HashSet<>();
        Object rolesClaim = jwt.getClaim("roles");
        if (rolesClaim instanceof Collection<?> col) {
            col.forEach(r -> roles.add(String.valueOf(r)));
        }
        Object realmAccess = jwt.getClaim("realm_access");
        if (realmAccess instanceof Map<?, ?> map && map.get("roles") instanceof List<?> list) {
            list.forEach(r -> roles.add(String.valueOf(r)));
        }
        return new SecurityContext(tenantId, sub, jti, Set.copyOf(roles));
    }
}
