package com.org.learning.crypto.hash.nonkeyed.sm3;

import com.org.learning.crypto.hash.nonkeyed.HashFunction;
import org.bouncycastle.crypto.digests.SM3Digest;

/**
 * SM3 (GB/T 32905-2016, ISO/IEC 10118-3:2018): China's national hash standard. A 256-bit Merkle–Damgård design
 * shaped like SHA-256 (512-bit blocks, 64 rounds, 32-bit words) with a different message expansion and more
 * mixing per round. Chinese commercial cryptography requires it alongside SM2 signatures and SM4 encryption, and
 * TLS 1.3 has ShangMi cipher suites built on it (RFC 8998). No practical attack is known (as of 2026). Not in the
 * JDK (as of Java 27), so this goes through Bouncy Castle.
 */
public final class Sm3 implements HashFunction {

    public static final int DIGEST_LENGTH = 32;

    @Override
    public String algorithm() {
        return "SM3";
    }

    @Override
    public int digestLength() {
        return DIGEST_LENGTH;
    }

    @Override
    public byte[] hash(byte[] message) {
        SM3Digest digest = new SM3Digest();
        digest.update(message, 0, message.length);
        byte[] out = new byte[DIGEST_LENGTH];
        digest.doFinal(out, 0);
        return out;
    }
}
