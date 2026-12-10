package com.org.learning.crypto.symmetric.aes.cfb;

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
 * AES in CFB (Cipher FeedBack) mode, 128-bit segments: {@code Cᵢ = Pᵢ ⊕ AES(K, Cᵢ₋₁)}, with {@code C₀ = IV}.
 * It turns the block cipher into a self-synchronising stream cipher: no padding, ciphertext as long as the
 * plaintext, and after a lost or corrupted block the next block decrypts correctly again.
 *
 * <ul>
 *   <li>Only the AES <i>encrypt</i> direction is used, for both encryption and decryption.</li>
 *   <li>The IV must be unpredictable, as in CBC. Encryption is sequential; decryption can run in parallel.</li>
 *   <li>No integrity, and malleable: flipping a ciphertext bit flips the same plaintext bit (and garbles the
 *       next block). Rare in new designs; listed here because the JDK and older protocols still offer it.</li>
 * </ul>
 */
public final class AesCfb implements SymmetricCipher {

    public static final String TRANSFORMATION = "AES/CFB/NoPadding";
    static final int IV_LENGTH = 16;

    private final SecretKey key;

    public AesCfb(SecretKey key) {
        this.key = AesKeys.requireAes(key);
    }

    @Override
    public String algorithm() {
        return TRANSFORMATION;
    }

    @Override
    public byte[] encrypt(byte[] plaintext) {
        byte[] iv = Bytes.random(IV_LENGTH);
        return Bytes.concat(iv, run(Cipher.ENCRYPT_MODE, iv, plaintext));
    }

    @Override
    public byte[] decrypt(byte[] message) {
        if (message.length < IV_LENGTH) {
            throw new CryptoException("message shorter than its IV");
        }
        return run(Cipher.DECRYPT_MODE, Arrays.copyOfRange(message, 0, IV_LENGTH),
                Arrays.copyOfRange(message, IV_LENGTH, message.length));
    }

    /** One CFB pass under a caller-chosen IV; package-private for known-answer tests. */
    byte[] run(int mode, byte[] iv, byte[] input) {
        try {
            Cipher cipher = Cipher.getInstance(TRANSFORMATION);
            cipher.init(mode, key, new IvParameterSpec(iv));
            return cipher.doFinal(input);
        } catch (GeneralSecurityException e) {
            throw new CryptoException("AES-CFB failed", e);
        }
    }
}
