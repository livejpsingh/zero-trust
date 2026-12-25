package com.zerotrust.common.crypto;

import javax.crypto.Cipher;
import javax.crypto.KDF;
import javax.crypto.KEM;
import javax.crypto.Mac;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.HKDFParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.Signature;
import java.security.spec.AlgorithmParameterSpec;
import java.security.spec.NamedParameterSpec;

/**
 * Native JDK 25 Post-Quantum Cryptography provider (NIST Category 5):
 * - HKDF-SHA512 (JEP 510) for symmetric key derivation
 * - HMAC-SHA512 for keyed message authentication
 * - AES-256-GCM for authenticated encryption
 * - ML-KEM-1024 (FIPS 203) for quantum-safe key encapsulation
 * - ML-DSA-87 (FIPS 204) for quantum-safe digital signatures
 * - SLH-DSA-SHA2-256f (FIPS 205) for stateless hash-based signatures
 */
public class PqcCryptoProvider implements CryptoProvider {

    private static final String KDF_ALG = "HKDF-SHA512";
    private static final String HMAC_ALG = "HmacSHA512";
    private static final String KEM_ALG = "ML-KEM-1024";
    private static final String SIG_ALG = "ML-DSA-87";
    private static final String HASH_SIG_ALG = "SLH-DSA-SHA2-256f";
    private static final int GCM_IV_BYTES = 12;
    private static final int GCM_TAG_BITS = 128;

    private final SecureRandom secureRandom = new SecureRandom();

    @Override
    public String kdfAlgorithm() {
        return KDF_ALG;
    }

    @Override
    public String kemAlgorithm() {
        return KEM_ALG;
    }

    @Override
    public String signatureAlgorithm() {
        return SIG_ALG;
    }

    @Override
    public String hashSignatureAlgorithm() {
        return HASH_SIG_ALG;
    }

    @Override
    public byte[] deriveKey(byte[] ikm, byte[] salt, byte[] info, int lengthBytes) {
        try {
            KDF hkdf = KDF.getInstance(KDF_ALG);
            AlgorithmParameterSpec params = HKDFParameterSpec.ofExtract()
                    .addIKM(ikm)
                    .addSalt(salt)
                    .thenExpand(info, lengthBytes);
            return hkdf.deriveData(params);
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("HKDF-SHA512 key derivation failed", e);
        }
    }

    @Override
    public byte[] hmacSha512(byte[] key, byte[] data) {
        try {
            Mac mac = Mac.getInstance(HMAC_ALG);
            mac.init(new SecretKeySpec(key, HMAC_ALG));
            return mac.doFinal(data);
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("HMAC-SHA512 computation failed", e);
        }
    }

    @Override
    public AesGcmCiphertext encryptAes256Gcm(byte[] key32, byte[] plaintext, byte[] aad) {
        try {
            byte[] iv = new byte[GCM_IV_BYTES];
            secureRandom.nextBytes(iv);
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(key32, "AES"), new GCMParameterSpec(GCM_TAG_BITS, iv));
            if (aad != null && aad.length > 0) {
                cipher.updateAAD(aad);
            }
            return new AesGcmCiphertext(iv, cipher.doFinal(plaintext));
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("AES-256-GCM encryption failed", e);
        }
    }

    @Override
    public byte[] decryptAes256Gcm(byte[] key32, AesGcmCiphertext encrypted, byte[] aad) {
        try {
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.DECRYPT_MODE, new SecretKeySpec(key32, "AES"), new GCMParameterSpec(GCM_TAG_BITS, encrypted.iv()));
            if (aad != null && aad.length > 0) {
                cipher.updateAAD(aad);
            }
            return cipher.doFinal(encrypted.ciphertext());
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("AES-256-GCM decryption failed", e);
        }
    }

    @Override
    public KeyPair generateKemKeyPair() {
        try {
            KeyPairGenerator kpg = KeyPairGenerator.getInstance("ML-KEM");
            kpg.initialize(NamedParameterSpec.ML_KEM_1024);
            return kpg.generateKeyPair();
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("ML-KEM-1024 key pair generation failed", e);
        }
    }

    @Override
    public KemEncapsulation encapsulate(PublicKey recipientPublicKey) {
        try {
            KEM kem = KEM.getInstance(KEM_ALG);
            KEM.Encapsulator encapsulator = kem.newEncapsulator(recipientPublicKey);
            KEM.Encapsulated encapsulated = encapsulator.encapsulate();
            SecretKey key = encapsulated.key();
            return new KemEncapsulation(key.getEncoded(), encapsulated.encapsulation());
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("ML-KEM-1024 encapsulation failed", e);
        }
    }

    @Override
    public byte[] decapsulate(PrivateKey recipientPrivateKey, byte[] encapsulatedKey) {
        try {
            KEM kem = KEM.getInstance(KEM_ALG);
            KEM.Decapsulator decapsulator = kem.newDecapsulator(recipientPrivateKey);
            SecretKey key = decapsulator.decapsulate(encapsulatedKey);
            return key.getEncoded();
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("ML-KEM-1024 decapsulation failed", e);
        }
    }

    @Override
    public KeyPair generateSigningKeyPair() {
        try {
            KeyPairGenerator kpg = KeyPairGenerator.getInstance("ML-DSA");
            kpg.initialize(NamedParameterSpec.ML_DSA_87);
            return kpg.generateKeyPair();
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("ML-DSA-87 key pair generation failed", e);
        }
    }

    @Override
    public byte[] sign(PrivateKey privateKey, byte[] data) {
        return signWithAlg(SIG_ALG, privateKey, data);
    }

    @Override
    public boolean verify(PublicKey publicKey, byte[] data, byte[] signature) {
        return verifyWithAlg(SIG_ALG, publicKey, data, signature);
    }

    @Override
    public KeyPair generateHashSigningKeyPair() {
        try {
            KeyPairGenerator kpg = KeyPairGenerator.getInstance("SLH-DSA");
            kpg.initialize(new NamedParameterSpec(HASH_SIG_ALG));
            return kpg.generateKeyPair();
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("SLH-DSA-SHA2-256f key pair generation failed", e);
        }
    }

    @Override
    public byte[] signHashBased(PrivateKey privateKey, byte[] data) {
        return signWithAlg(HASH_SIG_ALG, privateKey, data);
    }

    @Override
    public boolean verifyHashBased(PublicKey publicKey, byte[] data, byte[] signature) {
        return verifyWithAlg(HASH_SIG_ALG, publicKey, data, signature);
    }

    private static byte[] signWithAlg(String alg, PrivateKey privateKey, byte[] data) {
        try {
            Signature sig = Signature.getInstance(alg);
            sig.initSign(privateKey);
            sig.update(data);
            return sig.sign();
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException(alg + " signing failed", e);
        }
    }

    private static boolean verifyWithAlg(String alg, PublicKey publicKey, byte[] data, byte[] signature) {
        try {
            Signature sig = Signature.getInstance(alg);
            sig.initVerify(publicKey);
            sig.update(data);
            return sig.verify(signature);
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException(alg + " verification failed", e);
        }
    }
}
