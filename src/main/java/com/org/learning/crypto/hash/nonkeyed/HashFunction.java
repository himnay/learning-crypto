package com.org.learning.crypto.hash.nonkeyed;

import com.org.learning.crypto.common.Bytes;

/**
 * A non-keyed (plain) cryptographic hash. Anyone can recompute it, so it proves integrity only (the data did not
 * change), never who produced the data. For authenticity you need a keyed hash: see
 * {@code com.org.learning.crypto.hash.keyed}.
 *
 * <p>Required properties: pre-image resistance (cannot recover the input), second pre-image resistance (cannot
 * find another input with the same hash as a given one), collision resistance (cannot find any two inputs with
 * the same hash) and the avalanche effect (flipping one input bit flips about half the output bits).
 */
public interface HashFunction {

    /** Standard name, for example {@code SHA-256}. */
    String algorithm();

    /** Output size in bytes. It is fixed, whatever the input size. */
    int digestLength();

    byte[] hash(byte[] message);

    default String hex(byte[] message) {
        return Bytes.hex(hash(message));
    }
}
