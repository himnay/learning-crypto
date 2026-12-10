package com.org.learning.crypto.hash.nonkeyed.keccak;

import com.org.learning.crypto.common.Bytes;
import com.org.learning.crypto.hash.nonkeyed.HashFunction;
import org.bouncycastle.crypto.digests.KeccakDigest;

import java.util.Arrays;

/**
 * Keccak-256: the hash Ethereum calls {@code keccak256} (Solidity, account addresses, function selectors, storage
 * slots). It is Keccak as it won the SHA-3 competition in 2012, <b>before</b> NIST changed the padding: FIPS 202
 * (2015) appends two domain bits before the {@code 10*1} padding, so SHA3-256 and Keccak-256 give different digests
 * for the same input. Ethereum launched on the original in 2015 and kept it.
 *
 * <p>The JDK has only the FIPS version ({@code SHA3-256}), so this goes through Bouncy Castle.
 * {@link KeccakSponge} builds both from scratch and shows the one-byte difference.
 */
public final class Keccak256 implements HashFunction {

    public static final int DIGEST_LENGTH = 32;

    @Override
    public String algorithm() {
        return "Keccak-256";
    }

    @Override
    public int digestLength() {
        return DIGEST_LENGTH;
    }

    @Override
    public byte[] hash(byte[] message) {
        KeccakDigest digest = new KeccakDigest(256);
        digest.update(message, 0, message.length);
        byte[] out = new byte[DIGEST_LENGTH];
        digest.doFinal(out, 0);
        return out;
    }

    /**
     * The 4-byte selector that picks which contract function an Ethereum transaction calls: the first 4 bytes of
     * Keccak-256 of the canonical signature, for example {@code transfer(address,uint256)}.
     */
    public static byte[] functionSelector(String signature) {
        return Arrays.copyOf(new Keccak256().hash(Bytes.utf8(signature)), 4);
    }
}
