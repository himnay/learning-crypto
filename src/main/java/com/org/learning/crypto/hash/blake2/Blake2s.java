package com.org.learning.crypto.hash.blake2;

import com.org.learning.crypto.hash.HashFunction;
import com.org.learning.crypto.mac.MacFunction;
import org.bouncycastle.crypto.digests.Blake2sDigest;

/**
 * BLAKE2s (RFC 7693): the 32-bit-word sibling of {@link Blake2b}, for 8- to 32-bit CPUs and small devices.
 * Digest 1 to 32 bytes, built-in keyed mode with a key of up to 32 bytes. WireGuard hashes with BLAKE2s, and
 * BLAKE3 reuses its round function.
 */
public final class Blake2s implements HashFunction {

    public static final int MAX_DIGEST_LENGTH = 32;
    public static final int MAX_KEY_LENGTH = 32;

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
        return run(new Blake2sDigest(null, digestLength, null, null), message);
    }

    /** Keyed BLAKE2s: a MAC in a single pass. */
    public MacFunction keyed(byte[] key) {
        if (key.length < 1 || key.length > MAX_KEY_LENGTH) {
            throw new IllegalArgumentException("BLAKE2s key must be 1..32 bytes, got " + key.length);
        }
        byte[] keyCopy = key.clone();
        return new MacFunction() {
            @Override
            public String algorithm() {
                return Blake2s.this.algorithm() + "-MAC";
            }

            @Override
            public byte[] tag(byte[] message) {
                return run(new Blake2sDigest(keyCopy, digestLength, null, null), message);
            }
        };
    }

    private static byte[] run(Blake2sDigest digest, byte[] message) {
        digest.update(message, 0, message.length);
        byte[] out = new byte[digest.getDigestSize()];
        digest.doFinal(out, 0);
        return out;
    }
}
