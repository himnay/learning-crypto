package com.org.learning.caas.server.domain;

import java.util.Arrays;
import java.util.stream.Collectors;

import com.org.learning.caas.server.error.CaasException;
import com.org.learning.caas.server.error.ErrorCode;
import com.org.learning.crypto.hash.nonkeyed.HashFunction;
import com.org.learning.crypto.hash.nonkeyed.blake2.Blake2b;
import com.org.learning.crypto.hash.nonkeyed.blake3.Blake3;
import com.org.learning.crypto.hash.nonkeyed.sha2.Sha2;
import com.org.learning.crypto.hash.nonkeyed.sha3.Sha3;

/** The digests the hash endpoint offers. Broken legacy hashes such as MD5 and SHA-1 are deliberately absent. */
public enum HashAlgorithm {
    SHA_256("SHA-256", Sha2.SHA_256),
    SHA_384("SHA-384", Sha2.SHA_384),
    SHA_512("SHA-512", Sha2.SHA_512),
    SHA3_256("SHA3-256", Sha3.SHA3_256),
    SHA3_512("SHA3-512", Sha3.SHA3_512),
    BLAKE2B_512("BLAKE2b-512", new Blake2b(64)),
    BLAKE3_256("BLAKE3-256", new Blake3(32));

    private static final String NAMES =
            Arrays.stream(values()).map(HashAlgorithm::displayName).collect(Collectors.joining(", "));

    private final String displayName;
    private final HashFunction function;

    HashAlgorithm(String displayName, HashFunction function) {
        this.displayName = displayName;
        this.function = function;
    }

    public String displayName() {
        return displayName;
    }

    public HashFunction function() {
        return function;
    }

    /** Matches the display name, ignoring case. */
    public static HashAlgorithm fromName(String name) {
        for (HashAlgorithm algorithm : values()) {
            if (algorithm.displayName.equalsIgnoreCase(name)) {
                return algorithm;
            }
        }
        throw new CaasException(ErrorCode.INVALID_REQUEST, "algorithm must be one of " + NAMES);
    }
}
