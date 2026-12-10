package com.org.learning.crypto.hash.nonkeyed.md5;

import com.org.learning.crypto.common.CryptoException;
import com.org.learning.crypto.hash.nonkeyed.HashFunction;

import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;

/**
 * MD5 (RFC 1321, 1992): 128-bit digest, Merkle–Damgård construction over 512-bit blocks.
 *
 * <p><b>Broken for security.</b> Identical-prefix collisions take seconds on a laptop (Wang et al., 2004).
 * Chosen-prefix collisions forged a rogue CA certificate (2008) and the Flame malware's fake Microsoft
 * code-signing certificate (2012). MD5 is also length-extendable. It is still fine as a non-adversarial
 * checksum (ETags, cache and dedup keys) where nobody gains anything from a collision.
 */
public final class Md5 implements HashFunction {

    public static final String ALGORITHM = "MD5";

    @Override
    public String algorithm() {
        return ALGORITHM;
    }

    @Override
    public int digestLength() {
        return 16;
    }

    @Override
    public byte[] hash(byte[] message) {
        try {
            // MessageDigest objects are stateful and not thread-safe: take a fresh one per call (it is cheap).
            return MessageDigest.getInstance(ALGORITHM).digest(message);
        } catch (NoSuchAlgorithmException e) {
            throw new CryptoException("every JDK must ship " + ALGORITHM, e);
        }
    }
}
