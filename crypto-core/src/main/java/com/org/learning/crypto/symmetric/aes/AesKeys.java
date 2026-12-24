package com.org.learning.crypto.symmetric.aes;

import com.org.learning.crypto.common.CryptoException;
import com.org.learning.crypto.hash.password.pbkdf2.Pbkdf2;

import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.spec.SecretKeySpec;
import java.security.NoSuchAlgorithmException;

/**
 * Where AES keys come from. AES keys are 128, 192 or 256 bits; the block is always 128 bits. (Sizes like 2048 or
 * 4096 bits belong to RSA, an asymmetric algorithm.)
 *
 * <p>AES-128 is still secure (as of 2026). AES-256 adds margin against Grover's quantum search, which halves the
 * effective key length, and is what CNSA 2.0 requires; it costs about 40% more rounds (14 vs 10).
 */
public final class AesKeys {

    private AesKeys() {
    }

    /** A random key from the JDK's {@link KeyGenerator}, backed by {@link java.security.SecureRandom}. */
    public static SecretKey generate(int bits) {
        requireKeyLength(bits / 8);
        try {
            KeyGenerator generator = KeyGenerator.getInstance("AES");
            generator.init(bits);
            return generator.generateKey();
        } catch (NoSuchAlgorithmException e) {
            throw new CryptoException("every JDK must ship AES", e);
        }
    }

    /** Wraps raw key bytes (16, 24 or 32 of them). */
    public static SecretKey of(byte[] raw) {
        requireKeyLength(raw.length);
        return new SecretKeySpec(raw, "AES");
    }

    /**
     * Password → AES key with PBKDF2-HMAC-SHA256. Store the salt next to the ciphertext: it is not secret, but
     * without it the same key cannot be derived again. Never use a password's bytes directly as a key.
     */
    public static SecretKey fromPassword(char[] password, byte[] salt, int iterations, int bits) {
        requireKeyLength(bits / 8);
        return of(Pbkdf2.derive(password, salt, iterations, bits / 8));
    }

    /** Checks that {@code key} is an AES key of a legal size and returns it. */
    public static SecretKey requireAes(SecretKey key) {
        if (!"AES".equalsIgnoreCase(key.getAlgorithm())) {
            throw new IllegalArgumentException("not an AES key: " + key.getAlgorithm());
        }
        byte[] encoded = key.getEncoded(); // null for keys that never leave an HSM
        if (encoded != null) {
            requireKeyLength(encoded.length);
        }
        return key;
    }

    /** The one check every AES class makes on raw key bytes. */
    public static void requireKeyLength(int bytes) {
        if (bytes != 16 && bytes != 24 && bytes != 32) {
            throw new IllegalArgumentException(
                    "AES keys are 16, 24 or 32 bytes (128, 192 or 256 bits), got " + bytes + " bytes");
        }
    }
}
