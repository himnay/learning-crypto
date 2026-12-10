package com.org.learning.crypto.hash.nonkeyed.keccak;

import com.org.learning.crypto.hash.nonkeyed.HashFunction;

import java.util.Arrays;

/**
 * The Keccak sponge built by hand: SHA3-224/256/384/512, SHAKE128/256 and Ethereum's Keccak-256 are this one class
 * with different parameters. SHA-256 chains a compression function over blocks (Merkle–Damgård, see
 * {@code Sha256FromScratch}); a sponge keeps a large 1600-bit state and works in two phases:
 * <pre>
 *   state = 0                                       25 lanes of 64 bits, a 5×5 array
 *   absorb:  for each r-byte block of pad(message):  state[0..r) ^= block;  state = Keccak-f[1600](state)
 *   squeeze: output state[0..r); while more output is needed: state = Keccak-f[1600](state), output again
 * </pre>
 * The rate r is the part of the state that meets the data. The capacity c = 1600 − 8r bits is never output, and
 * security is c/2 bits, which is why SHA3-256 uses r = 136 bytes (c = 512). Since the digest never reveals the
 * whole state, a sponge is not length-extendable, unlike SHA-256.
 *
 * <p>Keccak-f[1600] is 24 rounds of five steps: θ (each bit mixed with the parity of two neighbouring columns),
 * ρ (each lane rotated by its own offset), π (lanes moved to new positions), χ (the only non-linear step,
 * {@code a ^= ~b & c} along each row) and ι (a round constant, so the rounds differ).
 *
 * <p>The padding byte is the only difference between the variants: {@code 0x01} for original Keccak, {@code 0x06}
 * for SHA-3 (domain bits {@code 01} then padding), {@code 0x1F} for SHAKE (bits {@code 1111} then padding).
 */
public final class KeccakSponge implements HashFunction {

    private static final int ROUNDS = 24;
    private static final long[] ROUND_CONSTANTS = {
            0x0000000000000001L, 0x0000000000008082L, 0x800000000000808AL, 0x8000000080008000L,
            0x000000000000808BL, 0x0000000080000001L, 0x8000000080008081L, 0x8000000000008009L,
            0x000000000000008AL, 0x0000000000000088L, 0x0000000080008009L, 0x000000008000000AL,
            0x000000008000808BL, 0x800000000000008BL, 0x8000000000008089L, 0x8000000000008003L,
            0x8000000000008002L, 0x8000000000000080L, 0x000000000000800AL, 0x800000008000000AL,
            0x8000000080008081L, 0x8000000000008080L, 0x0000000080000001L, 0x8000000080008008L};
    /** ρ offsets, indexed by lane x + 5y. */
    private static final int[] ROTATIONS = {
            0, 1, 62, 28, 27,
            36, 44, 6, 55, 20,
            3, 10, 43, 25, 39,
            41, 45, 15, 21, 8,
            18, 2, 61, 56, 14};

    private final String name;
    private final int rateBytes;
    private final byte padding;
    private final int outputLength;

    private KeccakSponge(String name, int rateBytes, int padding, int outputLength) {
        this.name = name;
        this.rateBytes = rateBytes;
        this.padding = (byte) padding;
        this.outputLength = outputLength;
    }

    /** FIPS 202 SHA3-224, -256, -384 or -512. */
    public static KeccakSponge sha3(int bits) {
        return new KeccakSponge("SHA3-" + bits + " (from scratch)", rateFor(bits), 0x06, bits / 8);
    }

    /** Original Keccak with {@code bits} of output; {@code keccak(256)} is Ethereum's hash. */
    public static KeccakSponge keccak(int bits) {
        return new KeccakSponge("Keccak-" + bits + " (from scratch)", rateFor(bits), 0x01, bits / 8);
    }

    /** SHAKE128, an extendable-output function: any output length, 128-bit security. */
    public static KeccakSponge shake128(int outputBytes) {
        return new KeccakSponge("SHAKE128 (from scratch)", 168, 0x1F, outputBytes);
    }

    /** SHAKE256: any output length, 256-bit security. */
    public static KeccakSponge shake256(int outputBytes) {
        return new KeccakSponge("SHAKE256 (from scratch)", 136, 0x1F, outputBytes);
    }

    /** Capacity is twice the digest size, so the rate is what is left of the 200-byte state. */
    private static int rateFor(int bits) {
        if (bits != 224 && bits != 256 && bits != 384 && bits != 512) {
            throw new IllegalArgumentException("digest size must be 224, 256, 384 or 512 bits, got " + bits);
        }
        return 200 - 2 * (bits / 8);
    }

    @Override
    public String algorithm() {
        return name;
    }

    @Override
    public int digestLength() {
        return outputLength;
    }

    @Override
    public byte[] hash(byte[] message) {
        // pad: message ‖ padding byte ‖ 0x00… ‖ 0x80, to a whole number of blocks (the two may share one byte)
        int paddedLength = (message.length / rateBytes + 1) * rateBytes;
        byte[] padded = Arrays.copyOf(message, paddedLength);
        padded[message.length] ^= padding;
        padded[paddedLength - 1] ^= (byte) 0x80;

        long[] state = new long[25];
        for (int offset = 0; offset < paddedLength; offset += rateBytes) {
            for (int lane = 0; lane < rateBytes / 8; lane++) {
                state[lane] ^= littleEndianLong(padded, offset + 8 * lane);
            }
            permute(state);
        }

        byte[] out = new byte[outputLength];
        for (int produced = 0; ; ) {
            int chunk = Math.min(rateBytes, outputLength - produced);
            for (int i = 0; i < chunk; i++) {
                out[produced + i] = (byte) (state[i >>> 3] >>> (8 * (i & 7)));
            }
            produced += chunk;
            if (produced == outputLength) {
                return out;
            }
            permute(state);
        }
    }

    /** Keccak-f[1600]: 24 rounds of θ, ρ, π, χ, ι on lanes indexed x + 5y. */
    static void permute(long[] a) {
        long[] column = new long[5];
        long[] b = new long[25];
        for (int round = 0; round < ROUNDS; round++) {
            // θ: XOR every lane with the parities of the column to its left and the column to its right, rotated
            for (int x = 0; x < 5; x++) {
                column[x] = a[x] ^ a[x + 5] ^ a[x + 10] ^ a[x + 15] ^ a[x + 20];
            }
            for (int x = 0; x < 5; x++) {
                long d = column[(x + 4) % 5] ^ Long.rotateLeft(column[(x + 1) % 5], 1);
                for (int y = 0; y < 25; y += 5) {
                    a[y + x] ^= d;
                }
            }
            // ρ and π: rotate lane (x, y), then move it to (y, 2x + 3y)
            for (int x = 0; x < 5; x++) {
                for (int y = 0; y < 5; y++) {
                    b[y + 5 * ((2 * x + 3 * y) % 5)] = Long.rotateLeft(a[x + 5 * y], ROTATIONS[x + 5 * y]);
                }
            }
            // χ: the non-linear step, row by row
            for (int y = 0; y < 25; y += 5) {
                for (int x = 0; x < 5; x++) {
                    a[y + x] = b[y + x] ^ (~b[y + (x + 1) % 5] & b[y + (x + 2) % 5]);
                }
            }
            // ι: break the symmetry between rounds
            a[0] ^= ROUND_CONSTANTS[round];
        }
    }

    private static long littleEndianLong(byte[] bytes, int offset) {
        long value = 0;
        for (int i = 7; i >= 0; i--) {
            value = (value << 8) | (bytes[offset + i] & 0xffL);
        }
        return value;
    }
}
