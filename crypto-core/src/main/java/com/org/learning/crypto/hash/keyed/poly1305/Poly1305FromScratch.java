package com.org.learning.crypto.hash.keyed.poly1305;

import com.org.learning.crypto.hash.keyed.MacFunction;

import java.math.BigInteger;
import java.util.Arrays;

/**
 * Poly1305 (RFC 8439 §2.5), the MAC half of ChaCha20-Poly1305, written with {@link BigInteger} so the maths is
 * readable. It evaluates a polynomial over the prime field 2^130 − 5 (hence the name):
 * <pre>
 *   key = r (16 bytes, "clamped") ‖ s (16 bytes)
 *   acc = 0; for each 16-byte chunk c (with a 0x01 byte appended): acc = ((acc + c) · r) mod (2^130 − 5)
 *   tag = (acc + s) mod 2^128
 * </pre>
 * <b>A one-time MAC: never reuse a key.</b> Two tags under one key let an attacker solve for r and forge any
 * message. ChaCha20-Poly1305 therefore derives a fresh Poly1305 key for every message from ChaCha20 block 0
 * (see {@code ChaCha20Poly1305FromScratch}).
 *
 * <p>Educational: {@code BigInteger} arithmetic is not constant-time. Real implementations use fixed 26- or
 * 64-bit limbs.
 */
public final class Poly1305FromScratch implements MacFunction {

    public static final int KEY_LENGTH = 32;
    public static final int TAG_LENGTH = 16;

    private static final BigInteger P = BigInteger.ONE.shiftLeft(130).subtract(BigInteger.valueOf(5));
    private static final BigInteger MOD_2_128 = BigInteger.ONE.shiftLeft(128);

    private final BigInteger r;
    private final BigInteger s;

    public Poly1305FromScratch(byte[] key) {
        if (key.length != KEY_LENGTH) {
            throw new IllegalArgumentException("Poly1305 keys are 32 bytes, got " + key.length);
        }
        r = littleEndian(clamp(Arrays.copyOfRange(key, 0, 16)));
        s = littleEndian(Arrays.copyOfRange(key, 16, 32));
    }

    /**
     * Clears 22 bits of r (the top 4 bits of bytes 3, 7, 11, 15; the bottom 2 bits of bytes 4, 8, 12). The
     * designer chose this so fast implementations can multiply without carries overflowing.
     */
    static byte[] clamp(byte[] r) {
        r[3] &= 15;
        r[7] &= 15;
        r[11] &= 15;
        r[15] &= 15;
        r[4] &= (byte) 252;
        r[8] &= (byte) 252;
        r[12] &= (byte) 252;
        return r;
    }

    @Override
    public String algorithm() {
        return "Poly1305 (from scratch)";
    }

    @Override
    public byte[] tag(byte[] message) {
        BigInteger accumulator = BigInteger.ZERO;
        for (int offset = 0; offset < message.length; offset += 16) {
            int length = Math.min(16, message.length - offset);
            byte[] chunk = Arrays.copyOfRange(message, offset, offset + length + 1);
            chunk[length] = 1; // the appended 0x01 byte makes trailing zero bytes count
            accumulator = accumulator.add(littleEndian(chunk)).multiply(r).mod(P);
        }
        return toLittleEndian16(accumulator.add(s).mod(MOD_2_128));
    }

    private static BigInteger littleEndian(byte[] bytes) {
        byte[] bigEndian = new byte[bytes.length];
        for (int i = 0; i < bytes.length; i++) {
            bigEndian[i] = bytes[bytes.length - 1 - i];
        }
        return new BigInteger(1, bigEndian);
    }

    private static byte[] toLittleEndian16(BigInteger value) {
        byte[] out = new byte[TAG_LENGTH];
        for (int i = 0; i < TAG_LENGTH; i++) {
            out[i] = value.shiftRight(8 * i).byteValue();
        }
        return out;
    }
}
