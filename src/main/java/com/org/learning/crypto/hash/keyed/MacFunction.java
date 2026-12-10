package com.org.learning.crypto.hash.keyed;

import java.security.MessageDigest;

/**
 * A keyed hash, also called a MAC (message authentication code). Only holders of the shared secret key can
 * produce or check the tag, so it proves integrity <i>and</i> authenticity. Because both sides hold the same key,
 * it gives no non-repudiation: for that you need a digital signature (asymmetric).
 */
public interface MacFunction {

    /** Standard name, for example {@code HmacSHA256}. */
    String algorithm();

    /** The authentication tag for {@code message}. */
    byte[] tag(byte[] message);

    /**
     * Recomputes the tag and compares in constant time. A normal {@code Arrays.equals} returns at the first
     * differing byte, so its timing tells an attacker how many leading bytes of a guessed tag were right, and
     * lets them forge a tag byte by byte. {@link MessageDigest#isEqual} always looks at every byte.
     */
    default boolean verify(byte[] message, byte[] tag) {
        return MessageDigest.isEqual(tag(message), tag);
    }
}
