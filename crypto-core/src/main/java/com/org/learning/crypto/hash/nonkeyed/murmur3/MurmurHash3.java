package com.org.learning.crypto.hash.nonkeyed.murmur3;

import com.org.learning.crypto.common.Bytes;

/**
 * MurmurHash3 (Austin Appleby, 2011), the 32-bit x86 variant, built by hand: a fast <b>non-cryptographic</b> hash
 * for hash tables, Bloom filters and partitioning. Elasticsearch routes documents to shards with it, Spark
 * partitions with it, Guava and most Bloom-filter libraries offer it, and Cassandra's partitioner uses its 128-bit
 * sibling.
 *
 * <p>Each 4-byte block is multiplied, rotated and folded into the state; a final "fmix" step makes every input
 * bit affect every output bit. That gives excellent speed and spread, but no security: there is no secret, and
 * the seed does not act as one. Inputs that collide for <i>every</i> seed were published in 2012 (Aumasson,
 * Bernstein and Boßlet, "Hash-flooding DoS reloaded"). An attacker who chooses the keys of a Murmur-hashed table
 * can put them all in one bucket and turn O(1) lookups into O(n). Tables fed by untrusted input use a keyed PRF
 * instead: {@link com.org.learning.crypto.hash.keyed.siphash.SipHash}.
 */
public final class MurmurHash3 {

    private static final int C1 = 0xcc9e2d51;
    private static final int C2 = 0x1b873593;

    private MurmurHash3() {
    }

    /** MurmurHash3_x86_32 of {@code data}; matches Guava's {@code Hashing.murmur3_32_fixed(seed)}. */
    public static int hash32(byte[] data, int seed) {
        int h = seed;
        int blocks = data.length / 4;
        for (int i = 0; i < blocks; i++) {
            int offset = 4 * i;
            int k = (data[offset] & 0xff) | (data[offset + 1] & 0xff) << 8
                    | (data[offset + 2] & 0xff) << 16 | (data[offset + 3] & 0xff) << 24;
            h ^= mixKey(k);
            h = Integer.rotateLeft(h, 13);
            h = h * 5 + 0xe6546b64;
        }
        int tail = data.length & 3;
        if (tail > 0) {
            int offset = 4 * blocks;
            int k = 0;
            if (tail == 3) {
                k ^= (data[offset + 2] & 0xff) << 16;
            }
            if (tail >= 2) {
                k ^= (data[offset + 1] & 0xff) << 8;
            }
            k ^= data[offset] & 0xff;
            h ^= mixKey(k);
        }
        h ^= data.length;
        return finalMix(h);
    }

    /** Which of {@code buckets} a key falls into, as a shard router would pick it. */
    public static int bucket(String key, int buckets) {
        return Math.floorMod(hash32(Bytes.utf8(key), 0), buckets);
    }

    private static int mixKey(int k) {
        k *= C1;
        k = Integer.rotateLeft(k, 15);
        return k * C2;
    }

    /** fmix32: the avalanche step, so that each input bit flips each output bit with probability about 1/2. */
    private static int finalMix(int h) {
        h ^= h >>> 16;
        h *= 0x85ebca6b;
        h ^= h >>> 13;
        h *= 0xc2b2ae35;
        return h ^ (h >>> 16);
    }
}
