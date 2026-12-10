package com.org.learning.crypto.hash.nonkeyed.sha3;

import com.org.learning.crypto.common.CryptoException;
import com.org.learning.crypto.hash.nonkeyed.HashFunction;

import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;

/**
 * SHA-3 (FIPS 202, 2015), built-in since Java 9. A completely different design from SHA-2: the Keccak
 * <i>sponge</i>. A 1600-bit state absorbs the input in chunks (the "rate"); the rest of the state (the
 * "capacity", twice the security level) is never output. Because the digest reveals only part of the state,
 * SHA-3 is immune to length extension, so {@code SHA3(key ‖ message)} is a valid MAC (KMAC formalises it).
 *
 * <p>Not "better SHA-2": a standby with no shared internals, so one cryptanalytic breakthrough cannot take out
 * both. Ethereum uses Keccak-256, the pre-standard padding variant, which gives different output from SHA3-256.
 */
public enum Sha3 implements HashFunction {

    SHA3_224("SHA3-224", 28),
    SHA3_256("SHA3-256", 32),
    SHA3_384("SHA3-384", 48),
    SHA3_512("SHA3-512", 64);

    private final String algorithm;
    private final int digestLength;

    Sha3(String algorithm, int digestLength) {
        this.algorithm = algorithm;
        this.digestLength = digestLength;
    }

    @Override
    public String algorithm() {
        return algorithm;
    }

    @Override
    public int digestLength() {
        return digestLength;
    }

    @Override
    public byte[] hash(byte[] message) {
        try {
            return MessageDigest.getInstance(algorithm).digest(message);
        } catch (NoSuchAlgorithmException e) {
            throw new CryptoException("the JDK ships " + algorithm + " since Java 9", e);
        }
    }
}
