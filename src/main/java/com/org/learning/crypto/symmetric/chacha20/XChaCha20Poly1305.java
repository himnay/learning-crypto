package com.org.learning.crypto.symmetric.chacha20;

import com.org.learning.crypto.common.Bytes;
import com.org.learning.crypto.common.CryptoException;
import com.org.learning.crypto.symmetric.AeadCipher;

import java.util.Arrays;

/**
 * XChaCha20-Poly1305 (draft-irtf-cfrg-xchacha): ChaCha20-Poly1305 with a 192-bit nonce. The JDK does not ship it
 * (as of Java 27), so it is built from {@link ChaCha20FromScratch#hChaCha20} plus the JDK's ChaCha20-Poly1305:
 * <pre>
 *   subkey = HChaCha20(key, nonce[0..16])
 *   result = ChaCha20-Poly1305(subkey, 0x00000000 ‖ nonce[16..24], plaintext, aad)
 * </pre>
 * Why: with 24 random bytes, a nonce collision is negligible however many messages one key encrypts, so
 * "always pick a random nonce" becomes safe, with no counters to coordinate across machines. libsodium's default
 * secretbox-style AEAD.
 */
public final class XChaCha20Poly1305 implements AeadCipher {

    static final int NONCE_LENGTH = 24;

    private final byte[] key;

    public XChaCha20Poly1305(byte[] key) {
        if (key.length != 32) {
            throw new IllegalArgumentException("XChaCha20 keys are 32 bytes, got " + key.length);
        }
        this.key = key.clone();
    }

    @Override
    public String algorithm() {
        return "XChaCha20-Poly1305";
    }

    @Override
    public byte[] encrypt(byte[] plaintext, byte[] associatedData) {
        byte[] nonce = Bytes.random(NONCE_LENGTH);
        return Bytes.concat(nonce, encrypt(plaintext, associatedData, nonce));
    }

    /** Encrypts under a caller-chosen 24-byte nonce; package-private for known-answer tests. */
    byte[] encrypt(byte[] plaintext, byte[] associatedData, byte[] nonce) {
        return innerCipher(nonce).encrypt(plaintext, associatedData, innerNonce(nonce));
    }

    @Override
    public byte[] decrypt(byte[] message, byte[] associatedData) {
        if (message.length < NONCE_LENGTH + ChaCha20Poly1305.TAG_LENGTH) {
            throw new CryptoException("message shorter than nonce + tag");
        }
        byte[] nonce = Arrays.copyOfRange(message, 0, NONCE_LENGTH);
        return innerCipher(nonce).decrypt(innerNonce(nonce),
                Arrays.copyOfRange(message, NONCE_LENGTH, message.length), associatedData);
    }

    private ChaCha20Poly1305 innerCipher(byte[] nonce) {
        return new ChaCha20Poly1305(ChaCha20FromScratch.hChaCha20(key, Arrays.copyOf(nonce, 16)));
    }

    /** Four zero bytes, then the last 8 bytes of the 24-byte nonce. */
    private static byte[] innerNonce(byte[] nonce) {
        return Bytes.concat(new byte[4], Arrays.copyOfRange(nonce, 16, 24));
    }
}
