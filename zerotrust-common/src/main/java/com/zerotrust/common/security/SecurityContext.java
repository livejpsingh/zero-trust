package com.zerotrust.common.security;

import java.util.Set;

/**
 * Immutable zero-trust security context propagated via JDK 25 ScopedValue (JEP 506).
 */
public record SecurityContext(
        String tenantId,
        String actorSub,
        String jti,
        Set<String> roles
) {
    public boolean hasRole(String role) {
        return roles != null && roles.contains(role);
    }
}
