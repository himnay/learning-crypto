package com.org.learning.crypto.symmetric.chacha20;

import com.org.learning.crypto.common.Bytes;
import com.org.learning.crypto.common.CryptoException;
import com.org.learning.crypto.symmetric.AeadCipher;

import javax.crypto.Cipher;
import javax.crypto.SecretKey;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.security.GeneralSecurityException;
import java.util.Arrays;

/**
 * ChaCha20-Poly1305 (RFC 8439) through the JDK (built in since Java 11): the other TLS 1.3 AEAD next to AES-GCM,
 * and the cipher in WireGuard. The usual pick when the hardware has no AES instructions, and a safe default
 * everywhere: constant-time in plain software, with no table lookups.
 *
 * <ul>
 *   <li>256-bit key, 96-bit nonce, 128-bit tag. Message = nonce ‖ ciphertext ‖ tag.</li>
 *   <li>A 32-bit block counter limits one message to 256 GiB.</li>
 *   <li>The same nonce rule as GCM: never reuse one under a key. With random 96-bit nonces, rotate keys long
 *       before 2^32 messages, or use {@link XChaCha20Poly1305} and its 192-bit nonce.</li>
 * </ul>
 * {@link ChaCha20Poly1305FromScratch} builds the same thing by hand.
 */
public final class ChaCha20Poly1305 implements AeadCipher {

    public static final String TRANSFORMATION = "ChaCha20-Poly1305";
    static final int NONCE_LENGTH = 12;
    static final int TAG_LENGTH = 16;

    private final SecretKey key;

    public ChaCha20Poly1305(byte[] key) {
        if (key.length != 32) {
            throw new IllegalArgumentException("ChaCha20 keys are 32 bytes, got " + key.length);
        }
        this.key = new SecretKeySpec(key, "ChaCha20");
    }

    @Override
    public String algorithm() {
        return TRANSFORMATION;
    }

    @Override
    public byte[] encrypt(byte[] plaintext, byte[] associatedData) {
        byte[] nonce = Bytes.random(NONCE_LENGTH);
        return Bytes.concat(nonce, encrypt(plaintext, associatedData, nonce));
    }

    /** Encrypts under a caller-chosen nonce; package-private for known-answer tests. Returns ciphertext ‖ tag. */
    byte[] encrypt(byte[] plaintext, byte[] associatedData, byte[] nonce) {
        try {
            Cipher cipher = Cipher.getInstance(TRANSFORMATION);
            cipher.init(Cipher.ENCRYPT_MODE, key, new IvParameterSpec(nonce));
            cipher.updateAAD(associatedData);
            return cipher.doFinal(plaintext);
        } catch (GeneralSecurityException e) {
            throw new CryptoException("ChaCha20-Poly1305 encryption failed", e);
        }
    }

    @Override
    public byte[] decrypt(byte[] message, byte[] associatedData) {
        if (message.length < NONCE_LENGTH + TAG_LENGTH) {
            throw new CryptoException("message shorter than nonce + tag");
        }
        return decrypt(Arrays.copyOfRange(message, 0, NONCE_LENGTH),
                Arrays.copyOfRange(message, NONCE_LENGTH, message.length), associatedData);
    }

    /** Decrypts {@code ciphertext ‖ tag} under an explicit nonce. */
    byte[] decrypt(byte[] nonce, byte[] ciphertextAndTag, byte[] associatedData) {
        try {
            Cipher cipher = Cipher.getInstance(TRANSFORMATION);
            cipher.init(Cipher.DECRYPT_MODE, key, new IvParameterSpec(nonce));
            cipher.updateAAD(associatedData);
            return cipher.doFinal(ciphertextAndTag);
        } catch (GeneralSecurityException e) {
            throw new CryptoException("ChaCha20-Poly1305 authentication failed", e);
        }
    }
}
