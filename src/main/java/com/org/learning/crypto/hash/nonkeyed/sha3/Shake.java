package com.org.learning.crypto.hash.nonkeyed.sha3;

import org.bouncycastle.crypto.digests.SHAKEDigest;

/**
 * SHAKE128 and SHAKE256 (FIPS 202): extendable-output functions (XOFs). The same Keccak sponge as SHA-3, but
 * the caller picks the output length: keep squeezing the sponge for more bytes. A shorter output is a prefix of
 * a longer one for the same input.
 *
 * <p>The number is the security level in bits, not the output size. ML-KEM and ML-DSA, the post-quantum
 * standards, use SHAKE internally. The JDK only exposes fixed-length forms ({@code SHAKE128-256},
 * {@code SHAKE256-512}), so this class uses Bouncy Castle for arbitrary lengths.
 */
public enum Shake {

    SHAKE128(128),
    SHAKE256(256);

    private final int securityBits;

    Shake(int securityBits) {
        this.securityBits = securityBits;
    }

    /** {@code outputLength} bytes of SHAKE output for {@code message}. */
    public byte[] hash(byte[] message, int outputLength) {
        SHAKEDigest shake = new SHAKEDigest(securityBits);
        shake.update(message, 0, message.length);
        byte[] out = new byte[outputLength];
        shake.doFinal(out, 0, outputLength);
        return out;
    }
}
