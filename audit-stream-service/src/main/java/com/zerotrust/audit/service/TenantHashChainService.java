package com.zerotrust.audit.service;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.SerializationFeature;
import com.zerotrust.common.crypto.CryptoProvider;
import com.zerotrust.common.crypto.PqcCryptoProvider;
import com.zerotrust.common.event.SecurityEvent;
import io.micrometer.core.instrument.Counter;
import io.micrometer.core.instrument.MeterRegistry;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.temporal.ChronoUnit;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.Base64;
import java.util.HexFormat;

/**
 * Derives per-tenant keys via HKDF-SHA512, computes HMAC-SHA512 hash chains
 * over canonicalized events, wraps tenant DEKs with ML-KEM-1024 + AES-256-GCM,
 * and signs audit hashes with persistent ML-DSA-87 keys.
 */
@Service
public class TenantHashChainService {

    public static final String GENESIS_HASH = "0".repeat(128);

    private final byte[] masterSecret;
    private final ObjectMapper canonicalMapper;
    private final Counter hashChainFailuresCounter;
    private final CryptoProvider cryptoProvider;
    private final KeyPair auditSigningKeyPair;
    private final KeyPair tenantKemKeyPair;

    public TenantHashChainService(
            @Value("${zerotrust.audit.master-secret}") String masterSecret,
            @Value("${zerotrust.audit.key-dir:./keys}") String keyDir,
            ObjectMapper objectMapper,
            MeterRegistry meterRegistry
    ) {
        this.masterSecret = masterSecret.getBytes(StandardCharsets.UTF_8);
        this.canonicalMapper = objectMapper.copy()
                .configure(SerializationFeature.ORDER_MAP_ENTRIES_BY_KEYS, true);
        this.cryptoProvider = new PqcCryptoProvider();
        Path dir = Path.of(keyDir);
        this.auditSigningKeyPair = loadOrCreateKeyPair(dir, "audit-mldsa87", "ML-DSA", cryptoProvider::generateSigningKeyPair);
        this.tenantKemKeyPair = loadOrCreateKeyPair(dir, "tenant-mlkem1024", "ML-KEM", cryptoProvider::generateKemKeyPair);
        this.hashChainFailuresCounter = Counter.builder("audit_hash_chain_failures_total")
                .description("Total hash chain or PQC signature verification failures detected")
                .register(meterRegistry);
    }

    public byte[] deriveTenantKey(String tenantId) {
        return cryptoProvider.deriveKey(
                masterSecret,
                tenantId.getBytes(StandardCharsets.UTF_8),
                "zerotrust-audit-chain-v2".getBytes(StandardCharsets.UTF_8),
                64
        );
    }

    public CryptoProvider.KemEncapsulation encapsulateTenantDek() {
        return cryptoProvider.encapsulate(tenantKemKeyPair.getPublic());
    }

    public CryptoProvider.AesGcmCiphertext encryptPayloadWithKemDek(
            byte[] encapsulatedDek,
            byte[] plaintext,
            String tenantId
    ) {
        byte[] sharedSecret = cryptoProvider.decapsulate(tenantKemKeyPair.getPrivate(), encapsulatedDek);
        byte[] aesKey = cryptoProvider.deriveKey(
                sharedSecret,
                tenantId.getBytes(StandardCharsets.UTF_8),
                "zerotrust-aes256gcm-dek".getBytes(StandardCharsets.UTF_8),
                32
        );
        return cryptoProvider.encryptAes256Gcm(aesKey, plaintext, tenantId.getBytes(StandardCharsets.UTF_8));
    }

    public String signatureAlgorithm() {
        return cryptoProvider.signatureAlgorithm();
    }

    public String signHash(String currentHash) {
        byte[] sigBytes = cryptoProvider.sign(
                auditSigningKeyPair.getPrivate(),
                currentHash.getBytes(StandardCharsets.UTF_8)
        );
        return Base64.getEncoder().encodeToString(sigBytes);
    }

    /**
     * Fail-closed signature verification: null or blank signatures are rejected.
     */
    public boolean verifySignature(String currentHash, String base64Signature) {
        if (base64Signature == null || base64Signature.isBlank()) {
            return false;
        }
        byte[] sigBytes = Base64.getDecoder().decode(base64Signature);
        return cryptoProvider.verify(
                auditSigningKeyPair.getPublic(),
                currentHash.getBytes(StandardCharsets.UTF_8),
                sigBytes
        );
    }

    public String computeHash(String prevHash, SecurityEvent event) {
        try {
            byte[] tenantKey = deriveTenantKey(event.tenantId());
            ByteArrayOutputStream buf = new ByteArrayOutputStream();
            buf.write(prevHash.getBytes(StandardCharsets.UTF_8));
            buf.write(event.eventId().toString().getBytes(StandardCharsets.UTF_8));
            buf.write(event.tenantId().getBytes(StandardCharsets.UTF_8));
            buf.write(event.eventType().getBytes(StandardCharsets.UTF_8));
            buf.write(event.actorSub().getBytes(StandardCharsets.UTF_8));
            buf.write((event.jti() == null ? "" : event.jti()).getBytes(StandardCharsets.UTF_8));
            buf.write(event.sourceService().getBytes(StandardCharsets.UTF_8));
            buf.write(event.timestamp().truncatedTo(ChronoUnit.MICROS).toString().getBytes(StandardCharsets.UTF_8));
            buf.write(canonicalMapper.writeValueAsBytes(event.payload()));

            byte[] mac = cryptoProvider.hmacSha512(tenantKey, buf.toByteArray());
            return HexFormat.of().formatHex(mac);
        } catch (Exception e) {
            throw new IllegalStateException("Failed to compute HMAC-SHA512 audit hash", e);
        }
    }

    public boolean verifyLink(
            String expectedPrevHash,
            String storedPrevHash,
            String storedCurrentHash,
            String storedSignature,
            SecurityEvent event
    ) {
        boolean prevMatches = expectedPrevHash.equals(storedPrevHash);
        String recomputed = computeHash(storedPrevHash, event);
        boolean currentMatches = recomputed.equals(storedCurrentHash);
        boolean sigMatches = verifySignature(storedCurrentHash, storedSignature);
        if (!prevMatches || !currentMatches || !sigMatches) {
            hashChainFailuresCounter.increment();
            return false;
        }
        return true;
    }

    private static KeyPair loadOrCreateKeyPair(
            Path dir,
            String prefix,
            String keyFactoryAlg,
            java.util.function.Supplier<KeyPair> generator
    ) {
        Path pubPath = dir.resolve(prefix + ".pub");
        Path privPath = dir.resolve(prefix + ".key");
        try {
            if (Files.exists(pubPath) && Files.exists(privPath)) {
                KeyFactory kf = KeyFactory.getInstance(keyFactoryAlg);
                PublicKey pub = kf.generatePublic(new X509EncodedKeySpec(Files.readAllBytes(pubPath)));
                PrivateKey priv = kf.generatePrivate(new PKCS8EncodedKeySpec(Files.readAllBytes(privPath)));
                return new KeyPair(pub, priv);
            }
            Files.createDirectories(dir);
            KeyPair kp = generator.get();
            Files.write(pubPath, kp.getPublic().getEncoded());
            Files.write(privPath, kp.getPrivate().getEncoded());
            return kp;
        } catch (IOException | GeneralSecurityException e) {
            throw new IllegalStateException("Failed to load or persist keypair " + prefix, e);
        }
    }
}
