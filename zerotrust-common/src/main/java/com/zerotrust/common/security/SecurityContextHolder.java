package com.zerotrust.common.security;

import java.util.Optional;

/**
 * Holds the request-scoped {@link SecurityContext} using JDK 25 {@link ScopedValue} (JEP 506),
 * replacing ThreadLocal to prevent context leakage across virtual threads.
 */
public final class SecurityContextHolder {

    public static final ScopedValue<SecurityContext> CONTEXT = ScopedValue.newInstance();

    private SecurityContextHolder() {
    }

    public static Optional<SecurityContext> current() {
        return CONTEXT.isBound() ? Optional.of(CONTEXT.get()) : Optional.empty();
    }

    public static SecurityContext require() {
        if (!CONTEXT.isBound()) {
            throw new IllegalStateException("No SecurityContext bound to current ScopedValue");
        }
        return CONTEXT.get();
    }
}
