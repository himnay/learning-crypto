package com.org.learning.crypto.symmetric.rc4;

import com.org.learning.crypto.common.CryptoException;
import com.org.learning.crypto.symmetric.SymmetricCipher;

import javax.crypto.Cipher;
import javax.crypto.SecretKey;
import javax.crypto.spec.SecretKeySpec;
import java.security.GeneralSecurityException;

/**
 * RC4 through the JDK ({@code ARCFOUR}). <b>Broken: never use it.</b> Kept so the weaknesses can be seen.
 *
 * <ul>
 *   <li>Its keystream is biased. The second byte is 0 twice as often as it should be (Mantin and Shamir, 2001),
 *       and the first few hundred bytes have many more biases. Repeated encryptions of the same secret (a cookie
 *       in every HTTPS request) leak it: AlFardan et al. (2013) and RC4 NOMORE (2015).</li>
 *   <li>No nonce: one key = one keystream, so a reused key leaks {@code P₁ ⊕ P₂}.</li>
 *   <li>No integrity. Prohibited in TLS by RFC 7465 (2015). The JDK disables it for TLS but still offers the raw
 *       cipher, with keys of 40 to 1024 bits.</li>
 * </ul>
 * See {@link Rc4FromScratch} for the algorithm.
 */
public final class Rc4 implements SymmetricCipher {

    public static final String TRANSFORMATION = "ARCFOUR";

    private final SecretKey key;

    /** @param key 5 to 128 bytes, the JDK's range for ARCFOUR */
    public Rc4(byte[] key) {
        if (key.length < 5 || key.length > 128) {
            throw new IllegalArgumentException("the JDK's ARCFOUR takes 5..128-byte keys, got " + key.length);
        }
        this.key = new SecretKeySpec(key, TRANSFORMATION);
    }

    @Override
    public String algorithm() {
        return TRANSFORMATION;
    }

    /** Deterministic, with no IV: the same key and plaintext always give the same ciphertext. */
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
            throw new CryptoException("RC4 failed", e);
        }
    }
}
