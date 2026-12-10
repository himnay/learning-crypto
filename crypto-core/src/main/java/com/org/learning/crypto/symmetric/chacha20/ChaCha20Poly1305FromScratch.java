package com.org.learning.crypto.symmetric.chacha20;

import com.org.learning.crypto.common.Bytes;
import com.org.learning.crypto.common.CryptoException;
import com.org.learning.crypto.hash.keyed.poly1305.Poly1305FromScratch;

import java.security.MessageDigest;
import java.util.Arrays;

/**
 * The ChaCha20-Poly1305 AEAD construction (RFC 8439 §2.8) assembled from {@link ChaCha20FromScratch} and
 * {@link Poly1305FromScratch}. It matches the JDK's {@code ChaCha20-Poly1305} byte for byte.
 * <pre>
 *   otk        = first 32 bytes of ChaCha20 block 0          a fresh one-time Poly1305 key per (key, nonce)
 *   ciphertext = ChaCha20(key, nonce, counter from 1) ⊕ plaintext
 *   tag        = Poly1305(otk, aad ‖ pad16 ‖ ciphertext ‖ pad16 ‖ len(aad) ‖ len(ciphertext))
 * </pre>
 * The tag covers the associated data and the ciphertext, plus both lengths so data cannot slide between them.
 * Decryption recomputes the tag and compares in constant time <i>before</i> decrypting anything.
 */
public final class ChaCha20Poly1305FromScratch {

    public static final int TAG_LENGTH = 16;

    private ChaCha20Poly1305FromScratch() {
    }

    /** Returns {@code ciphertext ‖ tag}. */
    public static byte[] seal(byte[] key, byte[] nonce, byte[] plaintext, byte[] associatedData) {
        byte[] ciphertext = ChaCha20FromScratch.xor(key, 1, nonce, plaintext);
        return Bytes.concat(ciphertext, tag(key, nonce, ciphertext, associatedData));
    }

    /** Verifies the tag, then decrypts. Throws {@link CryptoException} if anything was changed. */
    public static byte[] open(byte[] key, byte[] nonce, byte[] sealed, byte[] associatedData) {
        if (sealed.length < TAG_LENGTH) {
            throw new CryptoException("sealed message shorter than its tag");
        }
        byte[] ciphertext = Arrays.copyOf(sealed, sealed.length - TAG_LENGTH);
        byte[] receivedTag = Arrays.copyOfRange(sealed, sealed.length - TAG_LENGTH, sealed.length);
        if (!MessageDigest.isEqual(tag(key, nonce, ciphertext, associatedData), receivedTag)) {
            throw new CryptoException("ChaCha20-Poly1305 authentication failed");
        }
        return ChaCha20FromScratch.xor(key, 1, nonce, ciphertext);
    }

    private static byte[] tag(byte[] key, byte[] nonce, byte[] ciphertext, byte[] associatedData) {
        byte[] oneTimeKey = Arrays.copyOf(ChaCha20FromScratch.block(key, 0, nonce), 32);
        byte[] macInput = Bytes.concat(
                associatedData, zeroPad16(associatedData.length),
                ciphertext, zeroPad16(ciphertext.length),
                littleEndian64(associatedData.length), littleEndian64(ciphertext.length));
        return new Poly1305FromScratch(oneTimeKey).tag(macInput);
    }

    private static byte[] zeroPad16(int length) {
        return new byte[Math.floorMod(-length, 16)];
    }

    private static byte[] littleEndian64(long value) {
        byte[] out = new byte[8];
        for (int i = 0; i < 8; i++) {
            out[i] = (byte) (value >>> (8 * i));
        }
        return out;
    }
}
