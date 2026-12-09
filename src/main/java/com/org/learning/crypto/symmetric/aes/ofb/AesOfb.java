package com.org.learning.crypto.symmetric.aes.ofb;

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
 * AES in OFB (Output FeedBack) mode: the keystream is {@code Oᵢ = AES(K, Oᵢ₋₁)}, with {@code O₀ = IV}, and
 * {@code Cᵢ = Pᵢ ⊕ Oᵢ}. The keystream never depends on the data, so it can be computed ahead of time, but it is
 * a chain, so it cannot be computed in parallel or seeked into (CTR can do both).
 *
 * <ul>
 *   <li>The IV must be unique per key. Reuse it and both messages share a keystream: {@code C₁ ⊕ C₂ = P₁ ⊕ P₂}.</li>
 *   <li>No padding; bit errors stay where they are (good for noisy links, which is why old satellite and radio
 *       protocols liked it).</li>
 *   <li>No integrity and fully malleable. Superseded by CTR (and by GCM when you need integrity).</li>
 * </ul>
 */
public final class AesOfb implements SymmetricCipher {

    public static final String TRANSFORMATION = "AES/OFB/NoPadding";
    static final int IV_LENGTH = 16;

    private final SecretKey key;

    public AesOfb(SecretKey key) {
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

    /** One OFB pass under a caller-chosen IV; package-private for known-answer tests. */
    byte[] run(int mode, byte[] iv, byte[] input) {
        try {
            Cipher cipher = Cipher.getInstance(TRANSFORMATION);
            cipher.init(mode, key, new IvParameterSpec(iv));
            return cipher.doFinal(input);
        } catch (GeneralSecurityException e) {
            throw new CryptoException("AES-OFB failed", e);
        }
    }
}
