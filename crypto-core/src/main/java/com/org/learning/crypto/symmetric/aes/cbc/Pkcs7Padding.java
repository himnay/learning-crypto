package com.org.learning.crypto.symmetric.aes.cbc;

import java.util.Arrays;

/**
 * PKCS#7 padding (RFC 5652 §6.3): append N bytes, each of value N, to reach a multiple of the block size. If the
 * data is already aligned, a whole extra block of N = blockSize is added, so the last byte always says how much to
 * strip and unpadding is never ambiguous.
 *
 * <p>The JDK calls it {@code PKCS5Padding}: PKCS#5 defined the same scheme for 8-byte blocks only, and the name
 * stuck when AES arrived. Stream-like modes (CTR, GCM, CFB, OFB) need no padding at all.
 */
public final class Pkcs7Padding {

    private Pkcs7Padding() {
    }

    public static byte[] pad(byte[] data, int blockSize) {
        int padLength = blockSize - data.length % blockSize; // 1..blockSize
        byte[] padded = Arrays.copyOf(data, data.length + padLength);
        Arrays.fill(padded, data.length, padded.length, (byte) padLength);
        return padded;
    }

    /**
     * Strips the padding, or throws if it is malformed. Telling an attacker <i>which</i> happened is a padding
     * oracle; see {@link PaddingOracleAttack}.
     */
    public static byte[] unpad(byte[] padded, int blockSize) {
        if (padded.length == 0 || padded.length % blockSize != 0) {
            throw new IllegalArgumentException("padded data must be a non-empty multiple of " + blockSize + " bytes");
        }
        int padLength = padded[padded.length - 1] & 0xff;
        if (padLength < 1 || padLength > blockSize) {
            throw new IllegalArgumentException("invalid padding");
        }
        for (int i = padded.length - padLength; i < padded.length; i++) {
            if ((padded[i] & 0xff) != padLength) {
                throw new IllegalArgumentException("invalid padding");
            }
        }
        return Arrays.copyOf(padded, padded.length - padLength);
    }
}
