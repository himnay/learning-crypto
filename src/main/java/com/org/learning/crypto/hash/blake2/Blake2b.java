package com.org.learning.crypto.hash.blake2;

import com.org.learning.crypto.hash.HashFunction;
import com.org.learning.crypto.mac.MacFunction;
import org.bouncycastle.crypto.digests.Blake2bDigest;

/**
 * BLAKE2b (RFC 7693, 2012): built from the ChaCha permutation, faster than MD5 in software yet with security
 * comparable to SHA-3. Tuned for 64-bit CPUs; the digest can be 1 to 64 bytes. It has a built-in keyed mode
 * (key up to 64 bytes) that replaces HMAC, and it is not length-extendable.
 *
 * <p>Used inside Argon2, as libsodium's {@code crypto_generichash}, and in IPFS; its 32-bit sibling
 * {@link Blake2s} is the hash in WireGuard. Not FIPS-approved, so FIPS-bound systems stay on SHA-2/SHA-3.
 */
public final class Blake2b implements HashFunction {

    public static final int MAX_DIGEST_LENGTH = 64;
    public static final int MAX_KEY_LENGTH = 64;

    private final int digestLength;

    /** BLAKE2b-512. */
    public Blake2b() {
        this(MAX_DIGEST_LENGTH);
    }

    /** @param digestLength output size in bytes, 1 to 64; BLAKE2b-256 (32 bytes) is a common choice */
    public Blake2b(int digestLength) {
        if (digestLength < 1 || digestLength > MAX_DIGEST_LENGTH) {
            throw new IllegalArgumentException("BLAKE2b digest length must be 1..64 bytes, got " + digestLength);
        }
        this.digestLength = digestLength;
    }

    @Override
    public String algorithm() {
        return "BLAKE2b-" + digestLength * 8;
    }

    @Override
    public int digestLength() {
        return digestLength;
    }

    @Override
    public byte[] hash(byte[] message) {
        return run(new Blake2bDigest(null, digestLength, null, null), message);
    }

    /** Keyed BLAKE2b: a MAC in a single pass, with no HMAC wrapper. */
    public MacFunction keyed(byte[] key) {
        if (key.length < 1 || key.length > MAX_KEY_LENGTH) {
            throw new IllegalArgumentException("BLAKE2b key must be 1..64 bytes, got " + key.length);
        }
        byte[] keyCopy = key.clone();
        return new MacFunction() {
            @Override
            public String algorithm() {
                return Blake2b.this.algorithm() + "-MAC";
            }

            @Override
            public byte[] tag(byte[] message) {
                return run(new Blake2bDigest(keyCopy, digestLength, null, null), message);
            }
        };
    }

    private static byte[] run(Blake2bDigest digest, byte[] message) {
        digest.update(message, 0, message.length);
        byte[] out = new byte[digest.getDigestSize()];
        digest.doFinal(out, 0);
        return out;
    }
}
