package com.org.learning.crypto.hash.keyed.siphash;

import com.org.learning.crypto.hash.keyed.MacFunction;

/**
 * SipHash (Aumasson and Bernstein, 2012), built by hand: a keyed hash for <b>short inputs</b>, with a 128-bit key
 * and a 64-bit output. It is a pseudorandom function, so it also works as a fast MAC for short messages, but it
 * was designed for hash tables. Keying the table's hash with a random per-process secret stops hash flooding: an
 * attacker who cannot compute the hash cannot choose keys that collide (compare
 * {@link com.org.learning.crypto.hash.nonkeyed.murmur3.MurmurHash3}).
 *
 * <p>Python's {@code dict} and {@code set} (SipHash-1-3 since 3.11), Rust's {@code HashMap} (SipHash-1-3), the
 * Linux kernel's network hash tables and many language runtimes use it. "SipHash-c-d" means c rounds per 8-byte
 * word and d rounds at the end: 2-4 is the conservative original, 1-3 the faster variant those runtimes chose.
 * <pre>
 *   v0..v3 = key-dependent words seeded with "somepseudorandomlygeneratedbytes"
 *   per 8-byte word m:  v3 ^= m;  c × SipRound;  v0 ^= m        (the last word carries the length in its top byte)
 *   finish:             v2 ^= 0xff;  d × SipRound;  output v0 ^ v1 ^ v2 ^ v3
 *   SipRound: add, rotate, XOR across the four words (ARX), like ChaCha's quarter round
 * </pre>
 */
public final class SipHash implements MacFunction {

    public static final int KEY_LENGTH = 16;

    private final long k0;
    private final long k1;
    private final int compressionRounds;
    private final int finalizationRounds;

    public SipHash(byte[] key, int compressionRounds, int finalizationRounds) {
        if (key.length != KEY_LENGTH) {
            throw new IllegalArgumentException("SipHash keys are 16 bytes, got " + key.length);
        }
        if (compressionRounds < 1 || finalizationRounds < 1) {
            throw new IllegalArgumentException("SipHash needs at least one round of each kind");
        }
        this.k0 = littleEndianLong(key, 0, 8);
        this.k1 = littleEndianLong(key, 8, 8);
        this.compressionRounds = compressionRounds;
        this.finalizationRounds = finalizationRounds;
    }

    /** SipHash-2-4, the original and the default. */
    public static SipHash sipHash24(byte[] key) {
        return new SipHash(key, 2, 4);
    }

    /** SipHash-1-3, the faster variant used by Python and Rust hash tables. */
    public static SipHash sipHash13(byte[] key) {
        return new SipHash(key, 1, 3);
    }

    @Override
    public String algorithm() {
        return "SipHash-" + compressionRounds + "-" + finalizationRounds;
    }

    /** The 8-byte tag: {@link #hash64} in little-endian byte order, as the reference implementation outputs it. */
    @Override
    public byte[] tag(byte[] message) {
        long hash = hash64(message);
        byte[] out = new byte[8];
        for (int i = 0; i < 8; i++) {
            out[i] = (byte) (hash >>> (8 * i));
        }
        return out;
    }

    /** The 64-bit hash, ready to pick a hash-table bucket. */
    public long hash64(byte[] message) {
        long[] v = {
                0x736f6d6570736575L ^ k0, // "somepseu"
                0x646f72616e646f6dL ^ k1, // "dorandom"
                0x6c7967656e657261L ^ k0, // "lygenera"
                0x7465646279746573L ^ k1};  // "tedbytes"
        int fullWords = message.length / 8;
        for (int i = 0; i < fullWords; i++) {
            compress(v, littleEndianLong(message, 8 * i, 8));
        }
        int remaining = message.length % 8;
        long last = ((long) message.length & 0xff) << 56 | littleEndianLong(message, 8 * fullWords, remaining);
        compress(v, last);

        v[2] ^= 0xff;
        for (int round = 0; round < finalizationRounds; round++) {
            sipRound(v);
        }
        return v[0] ^ v[1] ^ v[2] ^ v[3];
    }

    private void compress(long[] v, long word) {
        v[3] ^= word;
        for (int round = 0; round < compressionRounds; round++) {
            sipRound(v);
        }
        v[0] ^= word;
    }

    private static void sipRound(long[] v) {
        v[0] += v[1];
        v[1] = Long.rotateLeft(v[1], 13);
        v[1] ^= v[0];
        v[0] = Long.rotateLeft(v[0], 32);
        v[2] += v[3];
        v[3] = Long.rotateLeft(v[3], 16);
        v[3] ^= v[2];
        v[0] += v[3];
        v[3] = Long.rotateLeft(v[3], 21);
        v[3] ^= v[0];
        v[2] += v[1];
        v[1] = Long.rotateLeft(v[1], 17);
        v[1] ^= v[2];
        v[2] = Long.rotateLeft(v[2], 32);
    }

    private static long littleEndianLong(byte[] bytes, int offset, int length) {
        long value = 0;
        for (int i = length - 1; i >= 0; i--) {
            value = (value << 8) | (bytes[offset + i] & 0xffL);
        }
        return value;
    }
}
