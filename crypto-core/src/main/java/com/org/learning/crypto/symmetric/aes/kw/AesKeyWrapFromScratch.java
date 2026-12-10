package com.org.learning.crypto.symmetric.aes.kw;

import com.org.learning.crypto.common.CryptoException;
import com.org.learning.crypto.symmetric.aes.AesBlock;

import java.security.MessageDigest;
import java.util.Arrays;

/**
 * AES Key Wrap (RFC 3394 §2.2) built by hand on the AES block. The key to wrap is split into n 8-byte halves
 * R[1..n]; an 8-byte register A starts at the constant A6A6A6A6A6A6A6A6, and then six passes run over the halves:
 * <pre>
 *   for j = 0..5, for i = 1..n:
 *       B    = AES(KEK, A ‖ R[i])
 *       A    = top 8 bytes of B  ⊕  (n·j + i)          the step counter makes every step different
 *       R[i] = low 8 bytes of B
 *   output = A ‖ R[1] ‖ … ‖ R[n]
 * </pre>
 * Unwrapping runs the steps backwards with AES decryption; if A does not come back as A6A6…, the wrapped key was
 * changed or the KEK is wrong. Six passes make every output bit depend on every input bit.
 */
public final class AesKeyWrapFromScratch {

    private static final byte[] DEFAULT_IV = {(byte) 0xA6, (byte) 0xA6, (byte) 0xA6, (byte) 0xA6,
            (byte) 0xA6, (byte) 0xA6, (byte) 0xA6, (byte) 0xA6};

    private AesKeyWrapFromScratch() {
    }

    public static byte[] wrap(byte[] kek, byte[] key) {
        if (key.length < 16 || key.length % 8 != 0) {
            throw new IllegalArgumentException("KW wraps a multiple of 8 bytes, at least 16, got " + key.length);
        }
        AesBlock aes = new AesBlock(kek);
        int n = key.length / 8;
        byte[] a = DEFAULT_IV.clone();
        byte[][] r = halves(key, 0, n);
        for (int j = 0; j <= 5; j++) {
            for (int i = 1; i <= n; i++) {
                byte[] b = aes.encrypt(concat(a, r[i - 1]));
                a = Arrays.copyOf(b, 8);
                xorCounter(a, (long) n * j + i);
                r[i - 1] = Arrays.copyOfRange(b, 8, 16);
            }
        }
        byte[] out = new byte[8 * (n + 1)];
        System.arraycopy(a, 0, out, 0, 8);
        for (int i = 0; i < n; i++) {
            System.arraycopy(r[i], 0, out, 8 * (i + 1), 8);
        }
        return out;
    }

    public static byte[] unwrap(byte[] kek, byte[] wrapped) {
        if (wrapped.length < 24 || wrapped.length % 8 != 0) {
            throw new CryptoException("not a KW-wrapped key: " + wrapped.length + " bytes");
        }
        AesBlock aes = new AesBlock(kek);
        int n = wrapped.length / 8 - 1;
        byte[] a = Arrays.copyOf(wrapped, 8);
        byte[][] r = halves(wrapped, 8, n);
        for (int j = 5; j >= 0; j--) {
            for (int i = n; i >= 1; i--) {
                xorCounter(a, (long) n * j + i);
                byte[] b = aes.decrypt(concat(a, r[i - 1]));
                a = Arrays.copyOf(b, 8);
                r[i - 1] = Arrays.copyOfRange(b, 8, 16);
            }
        }
        if (!MessageDigest.isEqual(a, DEFAULT_IV)) {
            throw new CryptoException("key unwrap failed: wrong KEK or modified data");
        }
        byte[] key = new byte[8 * n];
        for (int i = 0; i < n; i++) {
            System.arraycopy(r[i], 0, key, 8 * i, 8);
        }
        return key;
    }

    private static byte[][] halves(byte[] data, int offset, int n) {
        byte[][] r = new byte[n][];
        for (int i = 0; i < n; i++) {
            r[i] = Arrays.copyOfRange(data, offset + 8 * i, offset + 8 * (i + 1));
        }
        return r;
    }

    /** XORs the step counter t, as a 64-bit big-endian number, into A. */
    private static void xorCounter(byte[] a, long t) {
        for (int k = 0; k < 8; k++) {
            a[7 - k] ^= (byte) (t >>> (8 * k));
        }
    }

    private static byte[] concat(byte[] a, byte[] b) {
        byte[] out = Arrays.copyOf(a, 16);
        System.arraycopy(b, 0, out, 8, 8);
        return out;
    }
}
