package com.org.learning.crypto.symmetric.chacha20;

/**
 * The ChaCha20 stream cipher (RFC 8439 §2.1–2.4) and HChaCha20, written out. ChaCha20 is pure ARX: 32-bit
 * Additions, Rotations and XORs. No table lookups means it runs in constant time in plain software, and it is fast
 * on CPUs without AES instructions, which is why phones and WireGuard like it.
 *
 * <p>The 4×4 state of 32-bit words:
 * <pre>
 *   "expa"  "nd 3"  "2-by"  "te k"      the constant "expand 32-byte k"
 *   key0    key1    key2    key3
 *   key4    key5    key6    key7        the 256-bit key
 *   counter nonce0  nonce1  nonce2      a 32-bit block counter and a 96-bit nonce
 * </pre>
 * 20 rounds (10 column rounds, 10 diagonal rounds) of quarter-rounds scramble a copy; adding the original state
 * back makes the block function one-way. The result is 64 bytes of keystream, XORed with the data.
 */
public final class ChaCha20FromScratch {

    public static final int KEY_LENGTH = 32;
    public static final int NONCE_LENGTH = 12;
    public static final int BLOCK_BYTES = 64;

    /** "expand 32-byte k" as four little-endian words: nothing-up-my-sleeve constants. */
    private static final int[] SIGMA = {0x61707865, 0x3320646e, 0x79622d32, 0x6b206574};

    private ChaCha20FromScratch() {
    }

    /** The core operation: mixes four words a, b, c, d of the state. */
    static void quarterRound(int[] x, int a, int b, int c, int d) {
        x[a] += x[b];
        x[d] = Integer.rotateLeft(x[d] ^ x[a], 16);
        x[c] += x[d];
        x[b] = Integer.rotateLeft(x[b] ^ x[c], 12);
        x[a] += x[b];
        x[d] = Integer.rotateLeft(x[d] ^ x[a], 8);
        x[c] += x[d];
        x[b] = Integer.rotateLeft(x[b] ^ x[c], 7);
    }

    /** 20 rounds: alternately mix the four columns and the four diagonals of the 4×4 state. */
    private static void twentyRounds(int[] x) {
        for (int i = 0; i < 10; i++) {
            quarterRound(x, 0, 4, 8, 12); // columns
            quarterRound(x, 1, 5, 9, 13);
            quarterRound(x, 2, 6, 10, 14);
            quarterRound(x, 3, 7, 11, 15);
            quarterRound(x, 0, 5, 10, 15); // diagonals
            quarterRound(x, 1, 6, 11, 12);
            quarterRound(x, 2, 7, 8, 13);
            quarterRound(x, 3, 4, 9, 14);
        }
    }

    /** The block function: 64 bytes of keystream for one counter value. */
    public static byte[] block(byte[] key, int counter, byte[] nonce) {
        requireLength(key, KEY_LENGTH, "key");
        requireLength(nonce, NONCE_LENGTH, "nonce");
        int[] state = new int[16];
        System.arraycopy(SIGMA, 0, state, 0, 4);
        for (int i = 0; i < 8; i++) {
            state[4 + i] = readIntLittleEndian(key, 4 * i);
        }
        state[12] = counter;
        for (int i = 0; i < 3; i++) {
            state[13 + i] = readIntLittleEndian(nonce, 4 * i);
        }
        int[] working = state.clone();
        twentyRounds(working);
        byte[] out = new byte[BLOCK_BYTES];
        for (int i = 0; i < 16; i++) {
            writeIntLittleEndian(working[i] + state[i], out, 4 * i); // feed-forward: what makes it one-way
        }
        return out;
    }

    /** Encrypts or decrypts (the same operation): XOR with keystream blocks counter, counter + 1, ... */
    public static byte[] xor(byte[] key, int initialCounter, byte[] nonce, byte[] input) {
        byte[] out = new byte[input.length];
        for (int offset = 0, counter = initialCounter; offset < input.length; offset += BLOCK_BYTES, counter++) {
            byte[] keystream = block(key, counter, nonce);
            int length = Math.min(BLOCK_BYTES, input.length - offset);
            for (int i = 0; i < length; i++) {
                out[offset + i] = (byte) (input[offset + i] ^ keystream[i]);
            }
        }
        return out;
    }

    /**
     * HChaCha20 (draft-irtf-cfrg-xchacha §2.2): the ChaCha20 rounds over key ‖ a 16-byte nonce, without the final
     * addition, keeping words 0–3 and 12–15. It maps a key and the first 16 bytes of a 24-byte XChaCha nonce to a
     * subkey (see {@link XChaCha20Poly1305}).
     */
    public static byte[] hChaCha20(byte[] key, byte[] nonce16) {
        requireLength(key, KEY_LENGTH, "key");
        requireLength(nonce16, 16, "HChaCha20 nonce");
        int[] state = new int[16];
        System.arraycopy(SIGMA, 0, state, 0, 4);
        for (int i = 0; i < 8; i++) {
            state[4 + i] = readIntLittleEndian(key, 4 * i);
        }
        for (int i = 0; i < 4; i++) {
            state[12 + i] = readIntLittleEndian(nonce16, 4 * i);
        }
        twentyRounds(state);
        byte[] subkey = new byte[32];
        for (int i = 0; i < 4; i++) {
            writeIntLittleEndian(state[i], subkey, 4 * i);
            writeIntLittleEndian(state[12 + i], subkey, 16 + 4 * i);
        }
        return subkey;
    }

    private static int readIntLittleEndian(byte[] bytes, int offset) {
        return (bytes[offset] & 0xff) | (bytes[offset + 1] & 0xff) << 8
                | (bytes[offset + 2] & 0xff) << 16 | (bytes[offset + 3] & 0xff) << 24;
    }

    private static void writeIntLittleEndian(int value, byte[] bytes, int offset) {
        bytes[offset] = (byte) value;
        bytes[offset + 1] = (byte) (value >>> 8);
        bytes[offset + 2] = (byte) (value >>> 16);
        bytes[offset + 3] = (byte) (value >>> 24);
    }

    private static void requireLength(byte[] value, int length, String name) {
        if (value.length != length) {
            throw new IllegalArgumentException("ChaCha20 " + name + " must be " + length + " bytes, got " + value.length);
        }
    }
}
