package com.zerotrust.common.crypto;

import java.security.KeyPair;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.util.Arrays;
import java.util.Objects;

/**
 * Crypto-agility abstraction allowing post-quantum and symmetric algorithms
 * to be swapped via configuration without altering service business logic.
 */
public interface CryptoProvider {

    record KemEncapsulation(byte[] sharedSecret, byte[] encapsulatedKey) {
        @Override
        public boolean equals(Object o) {
            return (this == o) || (o instanceof KemEncapsulation other
                    && Arrays.equals(sharedSecret, other.sharedSecret)
                    && Arrays.equals(encapsulatedKey, other.encapsulatedKey));
        }

        @Override
        public int hashCode() {
            return 31 * Arrays.hashCode(sharedSecret) + Arrays.hashCode(encapsulatedKey);
        }

        @Override
        public String toString() {
            return "KemEncapsulation[sharedSecret=" + Arrays.toString(sharedSecret)
                    + ", encapsulatedKey=" + Arrays.toString(encapsulatedKey) + "]";
        }
    }

    record AesGcmCiphertext(byte[] iv, byte[] ciphertext) {
        @Override
        public boolean equals(Object o) {
            return (this == o) || (o instanceof AesGcmCiphertext other
                    && Arrays.equals(iv, other.iv)
                    && Arrays.equals(ciphertext, other.ciphertext));
        }

        @Override
        public int hashCode() {
            return Objects.hash(Arrays.hashCode(iv), Arrays.hashCode(ciphertext));
        }

        @Override
        public String toString() {
            return "AesGcmCiphertext[iv=" + Arrays.toString(iv)
                    + ", ciphertext=" + Arrays.toString(ciphertext) + "]";
        }
    }

    String kdfAlgorithm();

    String kemAlgorithm();

    String signatureAlgorithm();

    String hashSignatureAlgorithm();

    byte[] deriveKey(byte[] ikm, byte[] salt, byte[] info, int lengthBytes);

    byte[] hmacSha512(byte[] key, byte[] data);

    AesGcmCiphertext encryptAes256Gcm(byte[] key32, byte[] plaintext, byte[] aad);

    byte[] decryptAes256Gcm(byte[] key32, AesGcmCiphertext encrypted, byte[] aad);

    KeyPair generateKemKeyPair();

    KemEncapsulation encapsulate(PublicKey recipientPublicKey);

    byte[] decapsulate(PrivateKey recipientPrivateKey, byte[] encapsulatedKey);

    KeyPair generateSigningKeyPair();

    byte[] sign(PrivateKey privateKey, byte[] data);

    boolean verify(PublicKey publicKey, byte[] data, byte[] signature);

    KeyPair generateHashSigningKeyPair();

    byte[] signHashBased(PrivateKey privateKey, byte[] data);

    boolean verifyHashBased(PublicKey publicKey, byte[] data, byte[] signature);
}
