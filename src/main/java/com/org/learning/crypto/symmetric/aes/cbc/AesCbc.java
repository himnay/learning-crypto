package com.org.learning.crypto.symmetric.aes.cbc;

import com.org.learning.crypto.common.Bytes;
import com.org.learning.crypto.common.CryptoException;
import com.org.learning.crypto.symmetric.SymmetricCipher;
import com.org.learning.crypto.symmetric.aes.AesKeys;

import javax.crypto.Cipher;
import javax.crypto.SecretKey;
import javax.crypto.spec.IvParameterSpec;
import java.security.GeneralSecurityException;
import java.util.Arrays;

/**
 * AES in CBC (Cipher Block Chaining) mode with PKCS#7 padding: {@code Cᵢ = AES(K, Pᵢ ⊕ Cᵢ₋₁)}, with
 * {@code C₀ = IV}. Chaining hides repeated blocks; a random IV makes equal messages encrypt differently.
 *
 * <ul>
 *   <li>The IV is 16 bytes (the block size) for every key size, and must be random and unpredictable. TLS 1.0's
 *       predictable IVs enabled BEAST (2011).</li>
 *   <li>Encryption is sequential, decryption can run in parallel.</li>
 *   <li><b>No integrity.</b> A server that reveals whether padding was valid is a decryption oracle
 *       ({@link PaddingOracleAttack}); flipping IV bits flips the same first-block plaintext bits. If you must use
 *       CBC, encrypt-then-MAC (HMAC over IV ‖ ciphertext, checked first). For new code use AES-GCM.</li>
 * </ul>
 * The JDK name {@code PKCS5Padding} is really PKCS#7 padding for 16-byte blocks (see {@link Pkcs7Padding}).
 */
public final class AesCbc implements SymmetricCipher {

    public static final String TRANSFORMATION = "AES/CBC/PKCS5Padding";
    static final int IV_LENGTH = 16;

    private final SecretKey key;

    public AesCbc(SecretKey key) {
        this.key = AesKeys.requireAes(key);
    }

    @Override
    public String algorithm() {
        return TRANSFORMATION;
    }

    @Override
    public byte[] encrypt(byte[] plaintext) {
        byte[] iv = Bytes.random(IV_LENGTH);
        return Bytes.concat(iv, encrypt(plaintext, iv));
    }

    /** Encrypts under a caller-chosen IV; only for known-answer tests. Never reuse an IV. */
    byte[] encrypt(byte[] plaintext, byte[] iv) {
        try {
            Cipher cipher = Cipher.getInstance(TRANSFORMATION);
            cipher.init(Cipher.ENCRYPT_MODE, key, new IvParameterSpec(iv));
            return cipher.doFinal(plaintext);
        } catch (GeneralSecurityException e) {
            throw new CryptoException("AES-CBC encryption failed", e);
        }
    }

    @Override
    public byte[] decrypt(byte[] message) {
        if (message.length < IV_LENGTH + 16 || message.length % 16 != 0) {
            throw new CryptoException("not an IV ‖ ciphertext message: " + message.length + " bytes");
        }
        byte[] iv = Arrays.copyOfRange(message, 0, IV_LENGTH);
        byte[] ciphertext = Arrays.copyOfRange(message, IV_LENGTH, message.length);
        try {
            Cipher cipher = Cipher.getInstance(TRANSFORMATION);
            cipher.init(Cipher.DECRYPT_MODE, key, new IvParameterSpec(iv));
            return cipher.doFinal(ciphertext); // BadPaddingException here is exactly what a padding oracle leaks
        } catch (GeneralSecurityException e) {
            throw new CryptoException("AES-CBC decryption failed", e);
        }
    }
}
