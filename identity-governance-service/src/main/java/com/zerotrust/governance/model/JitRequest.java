package com.zerotrust.governance.model;

import java.time.Instant;
import java.util.UUID;

public record JitRequest(
        UUID id,
        String tenantId,
        String requesterSub,
        String requesterName,
        String targetRole,
        String justification,
        String status,
        String approverSub,
        Instant requestedAt,
        Instant decidedAt,
        Instant expiresAt
) {
}
