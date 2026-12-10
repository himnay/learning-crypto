package com.org.learning.crypto.hash.nonkeyed.blake2;

import com.org.learning.crypto.hash.nonkeyed.HashFunction;
import org.bouncycastle.crypto.digests.Blake2sDigest;

/**
 * BLAKE2s (RFC 7693): the 32-bit-word sibling of {@link Blake2b}, for 8- to 32-bit CPUs and small devices.
 * Digest 1 to 32 bytes. WireGuard hashes with BLAKE2s, and BLAKE3 reuses its round function. Keyed mode:
 * {@link com.org.learning.crypto.hash.keyed.blake2.Blake2sMac}.
 */
public final class Blake2s implements HashFunction {

    public static final int MAX_DIGEST_LENGTH = 32;

    private final int digestLength;

    /** BLAKE2s-256. */
    public Blake2s() {
        this(MAX_DIGEST_LENGTH);
    }

    /** @param digestLength output size in bytes, 1 to 32 */
    public Blake2s(int digestLength) {
        if (digestLength < 1 || digestLength > MAX_DIGEST_LENGTH) {
            throw new IllegalArgumentException("BLAKE2s digest length must be 1..32 bytes, got " + digestLength);
        }
        this.digestLength = digestLength;
    }

    @Override
    public String algorithm() {
        return "BLAKE2s-" + digestLength * 8;
    }

    @Override
    public int digestLength() {
        return digestLength;
    }

    @Override
    public byte[] hash(byte[] message) {
        Blake2sDigest digest = new Blake2sDigest(null, digestLength, null, null);
        digest.update(message, 0, message.length);
        byte[] out = new byte[digestLength];
        digest.doFinal(out, 0);
        return out;
    }
}
