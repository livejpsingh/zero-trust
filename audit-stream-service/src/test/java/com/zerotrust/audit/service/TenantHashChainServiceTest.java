package com.zerotrust.audit.service;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.zerotrust.common.crypto.CryptoProvider;
import com.zerotrust.common.event.SecurityEvent;
import io.micrometer.core.instrument.simple.SimpleMeterRegistry;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.Map;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;

class TenantHashChainServiceTest {

    @TempDir
    Path tempKeyDir;

    @Test
    void shouldPersistKeysFailClosedOnNullSignatureAndVerifyAcrossRestarts() {
        SimpleMeterRegistry meterRegistry = new SimpleMeterRegistry();
        TenantHashChainService service = new TenantHashChainService(
                "master-secret-test-key",
                tempKeyDir.toString(),
                new ObjectMapper(),
                meterRegistry
        );

        byte[] alphaKey = service.deriveTenantKey("tenant-alpha");
        byte[] betaKey = service.deriveTenantKey("tenant-beta");
        assertThat(alphaKey).hasSize(64).isNotEqualTo(betaKey);

        CryptoProvider.KemEncapsulation enc = service.encapsulateTenantDek();
        CryptoProvider.AesGcmCiphertext ct = service.encryptPayloadWithKemDek(
                enc.encapsulatedKey(),
                "confidential".getBytes(StandardCharsets.UTF_8),
                "tenant-alpha"
        );
        assertThat(ct.ciphertext()).isNotEmpty();

        SecurityEvent event = new SecurityEvent(
                UUID.randomUUID(),
                "tenant-alpha",
                "API_ACCESS",
                "alice",
                "jti-1",
                "protected-domain-service",
                Instant.parse("2026-12-17T12:00:00Z"),
                Map.of("b", 2, "a", 1)
        );

        String hash = service.computeHash(TenantHashChainService.GENESIS_HASH, event);
        String signature = service.signHash(hash);
        assertThat(hash).hasSize(128);
        assertThat(service.signatureAlgorithm()).isEqualTo("ML-DSA-87");

        // Fail-closed check: null/blank signature must be rejected
        assertThat(service.verifyLink(
                TenantHashChainService.GENESIS_HASH,
                TenantHashChainService.GENESIS_HASH,
                hash,
                null,
                event
        )).isFalse();

        // Simulate service restart loading the same persisted ML-DSA-87 keypair
        TenantHashChainService restarted = new TenantHashChainService(
                "master-secret-test-key",
                tempKeyDir.toString(),
                new ObjectMapper(),
                meterRegistry
        );
        assertThat(restarted.verifyLink(
                TenantHashChainService.GENESIS_HASH,
                TenantHashChainService.GENESIS_HASH,
                hash,
                signature,
                event
        )).isTrue();
    }

    @Test
    void shouldMatchHashAfterMicrosecondTimestampTruncation() {
        SimpleMeterRegistry meterRegistry = new SimpleMeterRegistry();
        TenantHashChainService service = new TenantHashChainService(
                "master-secret-test-key",
                tempKeyDir.toString(),
                new ObjectMapper(),
                meterRegistry
        );

        Instant nanoInstant = Instant.parse("2026-12-23T10:51:30.625649789Z");
        Instant microInstant = nanoInstant.truncatedTo(ChronoUnit.MICROS);

        SecurityEvent original = new SecurityEvent(
                UUID.randomUUID(),
                "tenant-alpha",
                "JIT_REQUESTED",
                "dave",
                "jti-nano",
                "identity-governance-service",
                nanoInstant,
                Map.of("targetRole", "JIT_ELEVATED")
        );
        SecurityEvent fromDb = new SecurityEvent(
                original.eventId(),
                original.tenantId(),
                original.eventType(),
                original.actorSub(),
                original.jti(),
                original.sourceService(),
                microInstant,
                original.payload()
        );

        String hash = service.computeHash(TenantHashChainService.GENESIS_HASH, original);
        String signature = service.signHash(hash);

        assertThat(service.verifyLink(
                TenantHashChainService.GENESIS_HASH,
                TenantHashChainService.GENESIS_HASH,
                hash,
                signature,
                fromDb
        )).isTrue();
    }
}
