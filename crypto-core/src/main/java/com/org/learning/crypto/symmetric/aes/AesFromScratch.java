package com.org.learning.crypto.symmetric.aes;

import java.util.ArrayList;
import java.util.List;

/**
 * The AES block cipher (FIPS 197) written out for reading: key expansion, then 10, 12 or 14 rounds (for 128-,
 * 192- and 256-bit keys) of SubBytes → ShiftRows → MixColumns → AddRoundKey. Checked against FIPS 197 and the
 * JDK. It encrypts exactly one 16-byte block; a mode of operation (CBC, CTR, GCM...) turns that into a cipher
 * for messages.
 *
 * <ul>
 *   <li><b>SubBytes</b>: each byte through the S-box, the only non-linear step ("confusion").</li>
 *   <li><b>ShiftRows</b>: row r rotates left by r, spreading each column over four columns ("diffusion").</li>
 *   <li><b>MixColumns</b>: each column times a fixed matrix over GF(2^8); every output byte depends on all four
 *       input bytes. After two rounds every state byte depends on every input byte.</li>
 *   <li><b>AddRoundKey</b>: XOR with this round's 16 bytes of expanded key; the only step that uses the key.</li>
 * </ul>
 *
 * <p>Not for production: S-box table lookups take data-dependent time and leak the key through cache timing
 * (Bernstein, 2005). The JDK uses AES-NI instructions, which are constant-time and far faster.
 *
 * <p>The 16-byte state is in column-major order, which is the input order: byte i is row i % 4, column i / 4.
 */
public final class AesFromScratch {

    public static final int BLOCK_BYTES = 16;

    private static final int[] SBOX = new int[256];
    private static final int[] INV_SBOX = new int[256];

    static {
        // The S-box is not an arbitrary table: the multiplicative inverse in GF(2^8) (strongly non-linear), then a
        // fixed affine transform (so no byte maps to itself). Derived here instead of pasted from the standard.
        for (int x = 0; x < 256; x++) {
            int inverse = x == 0 ? 0 : power(x, 254); // x^254 = x^-1, because x^255 = 1 in GF(2^8)
            int s = inverse ^ rotl8(inverse, 1) ^ rotl8(inverse, 2) ^ rotl8(inverse, 3) ^ rotl8(inverse, 4) ^ 0x63;
            SBOX[x] = s;
            INV_SBOX[s] = x;
        }
    }

    private final int rounds;
    private final int[] roundKeyWords; // 4 words (16 bytes) per round key, rounds + 1 round keys

    public AesFromScratch(byte[] key) {
        AesKeys.requireKeyLength(key.length);
        int keyWords = key.length / 4; // Nk = 4, 6 or 8
        rounds = keyWords + 6;         // Nr = 10, 12 or 14
        roundKeyWords = expandKey(key, keyWords, rounds);
    }

    public int rounds() {
        return rounds;
    }

    public byte[] encryptBlock(byte[] block) {
        List<byte[]> states = encryptRounds(block);
        return states.getLast();
    }

    /**
     * The state after the initial AddRoundKey (index 0) and after each round (1 to Nr). The last entry is the
     * ciphertext. Watch how fast one changed input bit spreads.
     */
    public List<byte[]> encryptRounds(byte[] block) {
        requireBlock(block);
        byte[] state = block.clone();
        List<byte[]> trace = new ArrayList<>();
        addRoundKey(state, 0);
        trace.add(state.clone());
        for (int round = 1; round <= rounds; round++) {
            subBytes(state, SBOX);
            shiftRows(state);
            if (round != rounds) { // the final round skips MixColumns, which makes decryption symmetric
                mixColumns(state);
            }
            addRoundKey(state, round);
            trace.add(state.clone());
        }
        return trace;
    }

    public byte[] decryptBlock(byte[] block) {
        requireBlock(block);
        byte[] state = block.clone();
        addRoundKey(state, rounds);
        for (int round = rounds - 1; round >= 0; round--) {
            invShiftRows(state);
            subBytes(state, INV_SBOX);
            addRoundKey(state, round);
            if (round != 0) {
                invMixColumns(state);
            }
        }
        return state;
    }

    private void addRoundKey(byte[] state, int round) {
        for (int column = 0; column < 4; column++) {
            int word = roundKeyWords[4 * round + column];
            state[4 * column] ^= (byte) (word >>> 24);
            state[4 * column + 1] ^= (byte) (word >>> 16);
            state[4 * column + 2] ^= (byte) (word >>> 8);
            state[4 * column + 3] ^= (byte) word;
        }
    }

    private static void subBytes(byte[] state, int[] box) {
        for (int i = 0; i < BLOCK_BYTES; i++) {
            state[i] = (byte) box[state[i] & 0xff];
        }
    }

    private static void shiftRows(byte[] state) {
        byte[] before = state.clone();
        for (int row = 1; row < 4; row++) {
            for (int column = 0; column < 4; column++) {
                state[row + 4 * column] = before[row + 4 * ((column + row) % 4)];
            }
        }
    }

    private static void invShiftRows(byte[] state) {
        byte[] before = state.clone();
        for (int row = 1; row < 4; row++) {
            for (int column = 0; column < 4; column++) {
                state[row + 4 * ((column + row) % 4)] = before[row + 4 * column];
            }
        }
    }

    private static void mixColumns(byte[] state) {
        for (int column = 0; column < 4; column++) {
            int i = 4 * column;
            int a0 = state[i] & 0xff;
            int a1 = state[i + 1] & 0xff;
            int a2 = state[i + 2] & 0xff;
            int a3 = state[i + 3] & 0xff;
            state[i] = (byte) (mul(a0, 2) ^ mul(a1, 3) ^ a2 ^ a3);
            state[i + 1] = (byte) (a0 ^ mul(a1, 2) ^ mul(a2, 3) ^ a3);
            state[i + 2] = (byte) (a0 ^ a1 ^ mul(a2, 2) ^ mul(a3, 3));
            state[i + 3] = (byte) (mul(a0, 3) ^ a1 ^ a2 ^ mul(a3, 2));
        }
    }

    private static void invMixColumns(byte[] state) {
        for (int column = 0; column < 4; column++) {
            int i = 4 * column;
            int a0 = state[i] & 0xff;
            int a1 = state[i + 1] & 0xff;
            int a2 = state[i + 2] & 0xff;
            int a3 = state[i + 3] & 0xff;
            state[i] = (byte) (mul(a0, 14) ^ mul(a1, 11) ^ mul(a2, 13) ^ mul(a3, 9));
            state[i + 1] = (byte) (mul(a0, 9) ^ mul(a1, 14) ^ mul(a2, 11) ^ mul(a3, 13));
            state[i + 2] = (byte) (mul(a0, 13) ^ mul(a1, 9) ^ mul(a2, 14) ^ mul(a3, 11));
            state[i + 3] = (byte) (mul(a0, 11) ^ mul(a1, 13) ^ mul(a2, 9) ^ mul(a3, 14));
        }
    }

    /**
     * Key expansion: the key's Nk words, then each new word is the word Nk back XOR the previous word, which every
     * Nk-th step is rotated, put through the S-box and XORed with a round constant (powers of x in GF(2^8)).
     */
    private static int[] expandKey(byte[] key, int keyWords, int rounds) {
        int[] w = new int[4 * (rounds + 1)];
        for (int i = 0; i < keyWords; i++) {
            w[i] = (key[4 * i] & 0xff) << 24 | (key[4 * i + 1] & 0xff) << 16
                    | (key[4 * i + 2] & 0xff) << 8 | (key[4 * i + 3] & 0xff);
        }
        int roundConstant = 1;
        for (int i = keyWords; i < w.length; i++) {
            int temp = w[i - 1];
            if (i % keyWords == 0) {
                temp = subWord(Integer.rotateLeft(temp, 8)) ^ (roundConstant << 24);
                roundConstant = mul(roundConstant, 2);
            } else if (keyWords > 6 && i % keyWords == 4) { // AES-256 adds an extra S-box step
                temp = subWord(temp);
            }
            w[i] = w[i - keyWords] ^ temp;
        }
        return w;
    }

    private static int subWord(int word) {
        return SBOX[word >>> 24] << 24 | SBOX[(word >>> 16) & 0xff] << 16
                | SBOX[(word >>> 8) & 0xff] << 8 | SBOX[word & 0xff];
    }

    /** Multiplication in GF(2^8) modulo the AES polynomial x^8 + x^4 + x^3 + x + 1 (0x11b). */
    static int mul(int a, int b) {
        int product = 0;
        while (b != 0) {
            if ((b & 1) != 0) {
                product ^= a;
            }
            a <<= 1;
            if ((a & 0x100) != 0) {
                a ^= 0x11b;
            }
            b >>= 1;
        }
        return product;
    }

    private static int power(int base, int exponent) {
        int result = 1;
        while (exponent > 0) {
            if ((exponent & 1) != 0) {
                result = mul(result, base);
            }
            base = mul(base, base);
            exponent >>= 1;
        }
        return result;
    }

    private static int rotl8(int x, int shift) {
        return ((x << shift) | (x >>> (8 - shift))) & 0xff;
    }

    /** The S-box entry for {@code x}, exposed for tests. */
    static int sbox(int x) {
        return SBOX[x];
    }

    /** Round key word {@code i}, exposed for tests against FIPS 197 Appendix A. */
    int roundKeyWord(int i) {
        return roundKeyWords[i];
    }

    private static void requireBlock(byte[] block) {
        if (block.length != BLOCK_BYTES) {
            throw new IllegalArgumentException("AES blocks are 16 bytes, got " + block.length);
        }
    }
}
