package com.org.learning.crypto.hash.nonkeyed.sha2;

import com.org.learning.crypto.common.Bytes;
import com.org.learning.crypto.hash.nonkeyed.HashFunction;

import java.math.BigInteger;

import static java.lang.Integer.rotateRight;

/**
 * SHA-256 written out from FIPS 180-4 so every step is visible. For learning only: real code should use
 * {@link Sha2#SHA_256}, the JDK's intrinsic (SHA-NI accelerated).
 *
 * <p>The Merkle–Damgård construction:
 * <ol>
 *   <li>Pad: append {@code 0x80}, then zeros, then the message length in bits as a 64-bit big-endian number,
 *       so the total is a multiple of 64 bytes ({@link #padding}).</li>
 *   <li>Start from eight fixed 32-bit words, the initial state.</li>
 *   <li>For each 64-byte block, run the 64-round compression function and add its result into the state.</li>
 *   <li>The final state, written big-endian, <i>is</i> the digest.</li>
 * </ol>
 * Step 4 is why SHA-256 is length-extendable: the digest hands out the complete internal state, so anyone can
 * keep hashing from it ({@link #continueFrom}). See {@link LengthExtensionAttack}.
 */
public final class Sha256FromScratch implements HashFunction {

    static final int BLOCK_BYTES = 64;

    /** First 32 bits of the fractional parts of the square roots of the first 8 primes (FIPS 180-4 §5.3.3). */
    static final int[] INITIAL_STATE = fractionalBitsOfRoots(8, 2);

    /** First 32 bits of the fractional parts of the cube roots of the first 64 primes (FIPS 180-4 §4.2.2). */
    static final int[] K = fractionalBitsOfRoots(64, 3);

    @Override
    public String algorithm() {
        return "SHA-256 (from scratch)";
    }

    @Override
    public int digestLength() {
        return 32;
    }

    @Override
    public byte[] hash(byte[] message) {
        return run(INITIAL_STATE.clone(), message, 0);
    }

    /**
     * Resumes hashing from a published digest, as if the hidden input that produced it were still there.
     *
     * @param digest             a SHA-256 digest, which is the internal state after the last block
     * @param bytesAlreadyHashed the length of that hidden input <i>plus its padding</i> (a multiple of 64)
     * @param moreData           what to hash on top
     */
    public static byte[] continueFrom(byte[] digest, long bytesAlreadyHashed, byte[] moreData) {
        if (digest.length != 32) {
            throw new IllegalArgumentException("a SHA-256 digest is 32 bytes, got " + digest.length);
        }
        if (bytesAlreadyHashed % BLOCK_BYTES != 0) {
            throw new IllegalArgumentException("padded length must be a multiple of 64, got " + bytesAlreadyHashed);
        }
        int[] state = new int[8];
        for (int i = 0; i < 8; i++) {
            state[i] = readInt(digest, 4 * i);
        }
        return run(state, moreData, bytesAlreadyHashed);
    }

    /** The bytes SHA-256 appends to a message of {@code messageLength} bytes before compressing it. */
    public static byte[] padding(long messageLength) {
        int zeros = (int) Math.floorMod(-(messageLength + 9), (long) BLOCK_BYTES);
        byte[] pad = new byte[1 + zeros + 8];
        pad[0] = (byte) 0x80;
        long bitLength = messageLength * 8;
        for (int i = 0; i < 8; i++) {
            pad[pad.length - 1 - i] = (byte) (bitLength >>> (8 * i));
        }
        return pad;
    }

    private static byte[] run(int[] state, byte[] message, long bytesAlreadyHashed) {
        byte[] padded = Bytes.concat(message, padding(bytesAlreadyHashed + message.length));
        for (int offset = 0; offset < padded.length; offset += BLOCK_BYTES) {
            compress(state, padded, offset);
        }
        byte[] digest = new byte[32];
        for (int i = 0; i < 8; i++) {
            writeInt(state[i], digest, 4 * i);
        }
        return digest;
    }

    /** The compression function: 64 rounds over one 64-byte block, then add the result into the state. */
    static void compress(int[] state, byte[] block, int offset) {
        // Message schedule: the 16 words of the block are expanded to 64, one per round.
        int[] w = new int[64];
        for (int t = 0; t < 16; t++) {
            w[t] = readInt(block, offset + 4 * t);
        }
        for (int t = 16; t < 64; t++) {
            w[t] = smallSigma1(w[t - 2]) + w[t - 7] + smallSigma0(w[t - 15]) + w[t - 16];
        }

        int a = state[0];
        int b = state[1];
        int c = state[2];
        int d = state[3];
        int e = state[4];
        int f = state[5];
        int g = state[6];
        int h = state[7];
        for (int t = 0; t < 64; t++) {
            int t1 = h + bigSigma1(e) + choose(e, f, g) + K[t] + w[t];
            int t2 = bigSigma0(a) + majority(a, b, c);
            h = g;
            g = f;
            f = e;
            e = d + t1;
            d = c;
            c = b;
            b = a;
            a = t1 + t2;
        }
        // Davies–Meyer feed-forward: adding the old state makes the step one-way even if a round is inverted.
        state[0] += a;
        state[1] += b;
        state[2] += c;
        state[3] += d;
        state[4] += e;
        state[5] += f;
        state[6] += g;
        state[7] += h;
    }

    /** For each bit: if x then y else z. */
    private static int choose(int x, int y, int z) {
        return (x & y) ^ (~x & z);
    }

    /** For each bit: the value at least two of the three inputs have. */
    private static int majority(int x, int y, int z) {
        return (x & y) ^ (x & z) ^ (y & z);
    }

    private static int bigSigma0(int x) {
        return rotateRight(x, 2) ^ rotateRight(x, 13) ^ rotateRight(x, 22);
    }

    private static int bigSigma1(int x) {
        return rotateRight(x, 6) ^ rotateRight(x, 11) ^ rotateRight(x, 25);
    }

    private static int smallSigma0(int x) {
        return rotateRight(x, 7) ^ rotateRight(x, 18) ^ (x >>> 3);
    }

    private static int smallSigma1(int x) {
        return rotateRight(x, 17) ^ rotateRight(x, 19) ^ (x >>> 10);
    }

    /**
     * "Nothing up my sleeve" constants, derived here instead of pasted from the standard: for each of the first
     * {@code count} primes p, the first 32 bits of the fractional part of p^(1/root). Nobody could have chosen
     * them to hide a weakness.
     */
    private static int[] fractionalBitsOfRoots(int count, int root) {
        int[] out = new int[count];
        int found = 0;
        for (int n = 2; found < count; n++) {
            if (isPrime(n)) {
                // floor(p^(1/root) * 2^32) = floor((p * 2^(32 * root))^(1/root)).
                // Its low 32 bits are the first 32 bits of the fraction; intValue() keeps exactly those.
                out[found++] = integerRoot(BigInteger.valueOf(n).shiftLeft(32 * root), root).intValue();
            }
        }
        return out;
    }

    private static boolean isPrime(int n) {
        for (int divisor = 2; divisor * divisor <= n; divisor++) {
            if (n % divisor == 0) {
                return false;
            }
        }
        return n >= 2;
    }

    /** The largest x with x^k &lt;= n, by binary search. */
    private static BigInteger integerRoot(BigInteger n, int k) {
        BigInteger low = BigInteger.ZERO;
        BigInteger high = BigInteger.ONE.shiftLeft(n.bitLength() / k + 1);
        while (low.compareTo(high) < 0) {
            BigInteger mid = low.add(high).add(BigInteger.ONE).shiftRight(1);
            if (mid.pow(k).compareTo(n) <= 0) {
                low = mid;
            } else {
                high = mid.subtract(BigInteger.ONE);
            }
        }
        return low;
    }

    private static int readInt(byte[] bytes, int offset) {
        return (bytes[offset] & 0xff) << 24
                | (bytes[offset + 1] & 0xff) << 16
                | (bytes[offset + 2] & 0xff) << 8
                | (bytes[offset + 3] & 0xff);
    }

    private static void writeInt(int value, byte[] bytes, int offset) {
        bytes[offset] = (byte) (value >>> 24);
        bytes[offset + 1] = (byte) (value >>> 16);
        bytes[offset + 2] = (byte) (value >>> 8);
        bytes[offset + 3] = (byte) value;
    }
}
