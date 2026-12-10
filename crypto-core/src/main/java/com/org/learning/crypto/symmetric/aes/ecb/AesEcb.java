package com.org.learning.crypto.symmetric.aes.ecb;

import com.org.learning.crypto.common.CryptoException;
import com.org.learning.crypto.symmetric.SymmetricCipher;
import com.org.learning.crypto.symmetric.aes.AesKeys;

import javax.crypto.Cipher;
import javax.crypto.SecretKey;
import java.security.GeneralSecurityException;

/**
 * AES in ECB (Electronic CodeBook) mode: each 16-byte block encrypted on its own with the same key, no IV.
 *
 * <p><b>Never use it for data.</b> Equal plaintext blocks give equal ciphertext blocks, so structure leaks (the
 * "ECB penguin", see {@link EcbPatternLeak}), and blocks can be cut, reordered and replayed without detection.
 * Encrypting the same message twice gives the same ciphertext, so an observer sees repeats.
 *
 * <p>Trap: {@code Cipher.getInstance("AES")} with no mode means {@code AES/ECB/PKCS5Padding} in the JDK.
 * Always spell out the full transformation.
 */
public final class AesEcb implements SymmetricCipher {

    public static final String TRANSFORMATION = "AES/ECB/PKCS5Padding";

    private final SecretKey key;

    public AesEcb(SecretKey key) {
        this.key = AesKeys.requireAes(key);
    }

    @Override
    public String algorithm() {
        return TRANSFORMATION;
    }

    /** Deterministic: no IV, so the output is just the ciphertext. */
    @Override
    public byte[] encrypt(byte[] plaintext) {
        return run(Cipher.ENCRYPT_MODE, plaintext);
    }

    @Override
    public byte[] decrypt(byte[] ciphertext) {
        return run(Cipher.DECRYPT_MODE, ciphertext);
    }

    private byte[] run(int mode, byte[] input) {
        try {
            Cipher cipher = Cipher.getInstance(TRANSFORMATION);
            cipher.init(mode, key);
            return cipher.doFinal(input);
        } catch (GeneralSecurityException e) {
            throw new CryptoException("AES-ECB failed", e);
        }
    }
}
