package com.org.learning.crypto.hash.nonkeyed.sha2;

import com.org.learning.crypto.common.CryptoException;
import com.org.learning.crypto.hash.nonkeyed.HashFunction;

import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;

/**
 * The SHA-2 family (FIPS 180-4) through the JDK's built-in provider, which uses the CPU's SHA extensions when
 * present. SHA-256 is the default general-purpose hash: certificates, JWT RS256/ES256, package checksums, Bitcoin.
 *
 * <p>SHA-224/256 work on 32-bit words and 64-byte blocks; SHA-384/512 on 64-bit words and 128-byte blocks, so
 * SHA-512 is often faster than SHA-256 on 64-bit CPUs without SHA extensions. SHA-224, SHA-384, SHA-512/224
 * and SHA-512/256 are truncated variants with their own initial values. Truncation also blocks length extension,
 * because the digest no longer reveals the full internal state.
 */
public enum Sha2 implements HashFunction {

    SHA_224("SHA-224", 28),
    SHA_256("SHA-256", 32),
    SHA_384("SHA-384", 48),
    SHA_512("SHA-512", 64),
    SHA_512_224("SHA-512/224", 28),
    SHA_512_256("SHA-512/256", 32);

    private final String algorithm;
    private final int digestLength;

    Sha2(String algorithm, int digestLength) {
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
        return newDigest().digest(message);
    }

    /**
     * Streams a file through the digest in 8 KiB chunks, like {@code sha256sum FILE}: memory use stays flat for
     * any file size.
     */
    public byte[] hash(Path file) throws IOException {
        MessageDigest digest = newDigest();
        try (InputStream in = Files.newInputStream(file)) {
            byte[] buffer = new byte[8192];
            for (int read = in.read(buffer); read != -1; read = in.read(buffer)) {
                digest.update(buffer, 0, read);
            }
        }
        return digest.digest();
    }

    private MessageDigest newDigest() {
        try {
            // A MessageDigest is stateful and not thread-safe: one per call.
            return MessageDigest.getInstance(algorithm);
        } catch (NoSuchAlgorithmException e) {
            throw new CryptoException("every JDK must ship " + algorithm, e);
        }
    }
}
