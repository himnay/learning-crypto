package com.org.learning.crypto.hash.nonkeyed.ripemd160;

import com.org.learning.crypto.hash.nonkeyed.HashFunction;
import org.bouncycastle.crypto.digests.RIPEMD160Digest;

/**
 * RIPEMD-160 (Dobbertin, Bosselaers and Preneel, 1996): a 160-bit Merkle–Damgård hash from the European RIPE
 * project, designed in the open as an alternative to the NSA-designed SHA-1. Each block goes through two
 * independent lines of five rounds whose results are combined, and no collision attack on the full function is
 * known (as of 2026); published attacks reach only reduced-step versions.
 *
 * <p>Where you meet it: Bitcoin addresses ({@link BitcoinAddress}: HASH160 = RIPEMD-160(SHA-256(public key))),
 * and Ethereum's RIPEMD-160 precompiled contract, kept for Bitcoin interoperability. With 160 bits, collision
 * resistance is 2<sup>80</sup>: acceptable inside those formats, too thin for new designs. Not in the JDK (as of
 * Java 27), so this goes through Bouncy Castle.
 */
public final class Ripemd160 implements HashFunction {

    public static final int DIGEST_LENGTH = 20;

    @Override
    public String algorithm() {
        return "RIPEMD-160";
    }

    @Override
    public int digestLength() {
        return DIGEST_LENGTH;
    }

    @Override
    public byte[] hash(byte[] message) {
        RIPEMD160Digest digest = new RIPEMD160Digest();
        digest.update(message, 0, message.length);
        byte[] out = new byte[DIGEST_LENGTH];
        digest.doFinal(out, 0);
        return out;
    }
}
