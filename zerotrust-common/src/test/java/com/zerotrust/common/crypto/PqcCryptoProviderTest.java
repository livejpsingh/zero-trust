package com.zerotrust.common.crypto;

import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.security.KeyPair;

import static org.assertj.core.api.Assertions.assertThat;

class PqcCryptoProviderTest {

    private final CryptoProvider provider = new PqcCryptoProvider();

    @Test
    void shouldEncapsulateAndDecapsulateWithMlKem1024() {
        KeyPair kp = provider.generateKemKeyPair();
        CryptoProvider.KemEncapsulation enc = provider.encapsulate(kp.getPublic());
        byte[] decapsulated = provider.decapsulate(kp.getPrivate(), enc.encapsulatedKey());

        assertThat(enc.sharedSecret()).isNotEmpty();
        assertThat(decapsulated).isEqualTo(enc.sharedSecret());
    }

    @Test
    void shouldSignAndVerifyWithMlDsa87AndSlhDsa256() {
        byte[] message = "zerotrust-audit-payload".getBytes(StandardCharsets.UTF_8);
        byte[] tampered = "zerotrust-audit-tampered".getBytes(StandardCharsets.UTF_8);

        KeyPair mldsaKp = provider.generateSigningKeyPair();
        byte[] mldsaSig = provider.sign(mldsaKp.getPrivate(), message);
        assertThat(provider.verify(mldsaKp.getPublic(), message, mldsaSig)).isTrue();
        assertThat(provider.verify(mldsaKp.getPublic(), tampered, mldsaSig)).isFalse();

        KeyPair slhdsaKp = provider.generateHashSigningKeyPair();
        byte[] slhdsaSig = provider.signHashBased(slhdsaKp.getPrivate(), message);
        assertThat(provider.verifyHashBased(slhdsaKp.getPublic(), message, slhdsaSig)).isTrue();
        assertThat(provider.verifyHashBased(slhdsaKp.getPublic(), tampered, slhdsaSig)).isFalse();
    }

    @Test
    void shouldDeriveHkdfSha512HmacSha512AndEncryptAes256Gcm() {
        byte[] ikm = "master-key-material".getBytes(StandardCharsets.UTF_8);
        byte[] salt = "tenant-alpha".getBytes(StandardCharsets.UTF_8);
        byte[] info = "ctx".getBytes(StandardCharsets.UTF_8);

        byte[] aesKey = provider.deriveKey(ikm, salt, info, 32);
        byte[] macKey = provider.deriveKey(ikm, salt, info, 64);
        assertThat(aesKey).hasSize(32);
        assertThat(macKey).hasSize(64);

        byte[] plaintext = "sensitive-audit-payload".getBytes(StandardCharsets.UTF_8);
        byte[] mac = provider.hmacSha512(macKey, plaintext);
        assertThat(mac).hasSize(64);

        CryptoProvider.AesGcmCiphertext ct = provider.encryptAes256Gcm(aesKey, plaintext, salt);
        byte[] decrypted = provider.decryptAes256Gcm(aesKey, ct, salt);
        assertThat(decrypted).isEqualTo(plaintext);
    }
}
