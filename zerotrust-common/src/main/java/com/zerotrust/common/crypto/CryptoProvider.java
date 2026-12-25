package com.zerotrust.common.crypto;

import java.security.KeyPair;
import java.security.PrivateKey;
import java.security.PublicKey;

/**
 * Crypto-agility abstraction allowing post-quantum and symmetric algorithms
 * to be swapped via configuration without altering service business logic.
 */
public interface CryptoProvider {

    record KemEncapsulation(byte[] sharedSecret, byte[] encapsulatedKey) {}

    record AesGcmCiphertext(byte[] iv, byte[] ciphertext) {}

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
