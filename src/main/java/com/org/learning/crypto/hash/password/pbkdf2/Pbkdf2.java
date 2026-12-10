package com.org.learning.crypto.hash.password.pbkdf2;

import com.org.learning.crypto.common.Bytes;
import com.org.learning.crypto.common.CryptoException;
import com.org.learning.crypto.hash.password.PasswordHasher;
import com.org.learning.crypto.hash.password.PhcString;

import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.PBEKeySpec;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.util.Map;

/**
 * PBKDF2-HMAC-SHA256 (RFC 8018), built into the JDK. It runs HMAC {@code iterations} times in a chain, so
 * every guess costs the attacker the same number of HMAC calls.
 *
 * <p>It is CPU-hard only, not memory-hard, so GPUs and ASICs run it cheaply in parallel. Pick it when you need
 * FIPS 140 validation; otherwise prefer Argon2id. The same function turns a password into an AES key (see
 * {@code AesKeys.fromPassword}).
 *
 * <p>Stored as {@code $pbkdf2-sha256$i=600000$<salt>$<hash>}.
 */
public final class Pbkdf2 implements PasswordHasher {

    /** OWASP Password Storage Cheat Sheet figure for PBKDF2-HMAC-SHA256 (as of 2026). */
    public static final int DEFAULT_ITERATIONS = 600_000;

    static final String ID = "pbkdf2-sha256";
    private static final String ALGORITHM = "PBKDF2WithHmacSHA256";
    private static final int SALT_LENGTH = 16;
    private static final int HASH_LENGTH = 32;

    private final int iterations;

    public Pbkdf2() {
        this(DEFAULT_ITERATIONS);
    }

    public Pbkdf2(int iterations) {
        if (iterations < 1) {
            throw new IllegalArgumentException("iterations must be positive, got " + iterations);
        }
        this.iterations = iterations;
    }

    /** Raw PBKDF2-HMAC-SHA256: {@code length} bytes derived from the password and salt. */
    public static byte[] derive(char[] password, byte[] salt, int iterations, int length) {
        PBEKeySpec spec = new PBEKeySpec(password, salt, iterations, length * 8);
        try {
            return SecretKeyFactory.getInstance(ALGORITHM).generateSecret(spec).getEncoded();
        } catch (GeneralSecurityException e) {
            throw new CryptoException("PBKDF2 failed", e);
        } finally {
            spec.clearPassword(); // PBEKeySpec keeps its own copy of the password
        }
    }

    @Override
    public String hash(char[] password) {
        byte[] salt = Bytes.random(SALT_LENGTH);
        byte[] hash = derive(password, salt, iterations, HASH_LENGTH);
        return new PhcString(ID, null, Map.of("i", String.valueOf(iterations)), salt, hash).toString();
    }

    @Override
    public boolean verify(char[] password, String encoded) {
        PhcString stored = PhcString.parse(encoded);
        if (!ID.equals(stored.id())) {
            return false;
        }
        byte[] expected = stored.hash();
        byte[] actual = derive(password, stored.salt(), stored.intParam("i"), expected.length);
        return MessageDigest.isEqual(actual, expected);
    }

    @Override
    public boolean needsRehash(String encoded) {
        return PhcString.parse(encoded).intParam("i") < iterations;
    }
}
