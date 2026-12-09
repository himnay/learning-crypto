package com.org.learning.crypto.symmetric.aes.gcm;

import com.org.learning.crypto.common.Bytes;
import com.org.learning.crypto.common.CryptoException;
import com.org.learning.crypto.symmetric.AeadCipher;
import com.org.learning.crypto.symmetric.aes.AesKeys;

import javax.crypto.Cipher;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;
import java.security.GeneralSecurityException;
import java.util.Arrays;

/**
 * AES-GCM (Galois/Counter Mode, NIST SP 800-38D): the modern default. CTR-mode encryption plus a GHASH
 * authentication tag computed over the associated data and the ciphertext. TLS 1.3, QUIC, IPsec, SSH and JWE all
 * use it.
 *
 * <ul>
 *   <li>Message = 12-byte nonce ‖ ciphertext ‖ 16-byte tag (the JDK appends the tag to the ciphertext).</li>
 *   <li>96-bit nonce: the only length GCM uses directly; other lengths go through an extra GHASH step.</li>
 *   <li>Decryption checks the tag before releasing any plaintext and throws {@code AEADBadTagException} if
 *       anything was changed.</li>
 *   <li><b>Never reuse a nonce with the same key.</b> It leaks {@code P₁ ⊕ P₂}, as in CTR, and lets an attacker
 *       recover the GHASH key and forge tags for any message (Joux's "forbidden attack", 2006). With random
 *       nonces, NIST caps a key at 2^32 messages; rotate keys well before that, or use AES-GCM-SIV or
 *       XChaCha20-Poly1305 when you cannot guarantee unique nonces.</li>
 *   <li>At most about 64 GiB of plaintext per message (2^39 − 256 bits).</li>
 * </ul>
 */
public final class AesGcm implements AeadCipher {

    public static final String TRANSFORMATION = "AES/GCM/NoPadding";
    static final int NONCE_LENGTH = 12;
    static final int TAG_BITS = 128;

    private final SecretKey key;

    public AesGcm(SecretKey key) {
        this.key = AesKeys.requireAes(key);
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

    /**
     * Encrypts under a caller-chosen nonce; package-private for known-answer tests and the nonce-reuse demo. The
     * JDK refuses to reuse a nonce on the same {@code Cipher} object, but it cannot see across objects, which is
     * exactly how real reuse bugs happen.
     */
    byte[] encrypt(byte[] plaintext, byte[] associatedData, byte[] nonce) {
        try {
            Cipher cipher = Cipher.getInstance(TRANSFORMATION);
            cipher.init(Cipher.ENCRYPT_MODE, key, new GCMParameterSpec(TAG_BITS, nonce));
            cipher.updateAAD(associatedData);
            return cipher.doFinal(plaintext); // ciphertext ‖ tag
        } catch (GeneralSecurityException e) {
            throw new CryptoException("AES-GCM encryption failed", e);
        }
    }

    @Override
    public byte[] decrypt(byte[] message, byte[] associatedData) {
        if (message.length < NONCE_LENGTH + TAG_BITS / 8) {
            throw new CryptoException("message shorter than nonce + tag");
        }
        try {
            Cipher cipher = Cipher.getInstance(TRANSFORMATION);
            cipher.init(Cipher.DECRYPT_MODE, key,
                    new GCMParameterSpec(TAG_BITS, Arrays.copyOfRange(message, 0, NONCE_LENGTH)));
            cipher.updateAAD(associatedData);
            return cipher.doFinal(message, NONCE_LENGTH, message.length - NONCE_LENGTH);
        } catch (GeneralSecurityException e) {
            throw new CryptoException("AES-GCM authentication failed: wrong key, or the nonce, ciphertext, tag "
                    + "or associated data was changed", e);
        }
    }
}
