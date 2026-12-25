package com.zerotrust.common.event;

/**
 * Shared Kafka topic and Redis key prefix constants.
 */
public final class SecurityTopics {

    public static final String SECURITY_EVENTS = "zerotrust.security.events";
    public static final String REVOKED_JTI_PREFIX = "revoked:jti:";
    public static final String RATE_LIMIT_PREFIX = "ratelimit:";

    private SecurityTopics() {
    }
}
