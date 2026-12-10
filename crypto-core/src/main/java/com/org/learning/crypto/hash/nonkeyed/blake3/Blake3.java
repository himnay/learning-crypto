package com.org.learning.crypto.hash.nonkeyed.blake3;

import com.org.learning.crypto.common.Bytes;
import com.org.learning.crypto.hash.nonkeyed.HashFunction;
import org.bouncycastle.crypto.digests.Blake3Digest;
import org.bouncycastle.crypto.params.Blake3Parameters;

/**
 * BLAKE3 (2020): the BLAKE2s round function cut to 7 rounds and arranged as a Merkle tree over 1 KiB chunks, so
 * it can use SIMD lanes and every core. In software it is typically several times faster than SHA-256.
 *
 * <p>One function, three modes, any output length (it is an XOF):
 * <ul>
 *   <li>{@link #hash}: a plain hash, 32 bytes by default;</li>
 *   <li>keyed hash: a MAC with a 32-byte key, in
 *       {@link com.org.learning.crypto.hash.keyed.blake3.Blake3Mac};</li>
 *   <li>{@link #deriveKey}: a KDF that turns key material plus a context string into subkeys.</li>
 * </ul>
 * Used for build caches (Bazel remote cache), content addressing and deduplication. Not FIPS-approved.
 */
public final class Blake3 implements HashFunction {

    private final int digestLength;

    public Blake3() {
        this(32);
    }

    /** @param digestLength output size in bytes; any positive length, since BLAKE3 is extendable-output */
    public Blake3(int digestLength) {
        if (digestLength < 1) {
            throw new IllegalArgumentException("digest length must be positive, got " + digestLength);
        }
        this.digestLength = digestLength;
    }

    @Override
    public String algorithm() {
        return "BLAKE3";
    }

    @Override
    public int digestLength() {
        return digestLength;
    }

    @Override
    public byte[] hash(byte[] message) {
        return run(null, message, digestLength);
    }

    /**
     * Derive-key mode. The context should be hard-coded, globally unique and application-specific, for example
     * {@code "example.com files 2026-12-01 session tokens v1"}: different contexts give independent keys from
     * the same key material.
     */
    public byte[] deriveKey(String context, byte[] keyMaterial) {
        return run(Blake3Parameters.context(Bytes.utf8(context)), keyMaterial, digestLength);
    }

    /** Shared with the keyed mode in {@code hash.keyed.blake3}: {@code parameters} is null for plain hashing. */
    public static byte[] run(Blake3Parameters parameters, byte[] message, int outputLength) {
        Blake3Digest digest = new Blake3Digest();
        if (parameters != null) {
            digest.init(parameters);
        }
        digest.update(message, 0, message.length);
        byte[] out = new byte[outputLength];
        digest.doFinal(out, 0, outputLength);
        return out;
    }
}
