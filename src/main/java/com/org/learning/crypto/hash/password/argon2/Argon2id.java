package com.org.learning.crypto.hash.password.argon2;

import com.org.learning.crypto.common.Bytes;
import com.org.learning.crypto.hash.password.PasswordHasher;
import com.org.learning.crypto.hash.password.PhcString;
import org.bouncycastle.crypto.generators.Argon2BytesGenerator;
import org.bouncycastle.crypto.params.Argon2Parameters;

import java.nio.CharBuffer;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * Argon2id (RFC 9106; Password Hashing Competition winner, 2015), through Bouncy Castle: OWASP's first choice
 * for password storage (as of 2026). Memory-hard like scrypt, with independent knobs for memory (m), passes
 * over memory (t) and lanes (p).
 *
 * <p>The "id" hybrid does its first pass data-independently (resists side-channel attacks, like Argon2i) and
 * the rest data-dependently (resists GPU time-memory trade-offs, like Argon2d).
 *
 * <p>Stored as {@code $argon2id$v=19$m=19456,t=2,p=1$<salt>$<hash>}: the same PHC string libargon2,
 * argon2-cffi and Spring Security's {@code Argon2PasswordEncoder} produce, so hashes move between them.
 *
 * <p>Optional extras from the spec: a <i>secret</i> (a "pepper" kept outside the database, for example in a KMS,
 * so a stolen database alone is not enough to test guesses) and <i>associated data</i>.
 */
public final class Argon2id implements PasswordHasher {

    /** OWASP minimum (as of 2026): 19 MiB of memory, 2 passes, 1 lane. */
    public static final int DEFAULT_MEMORY_KIB = 19_456;
    public static final int DEFAULT_ITERATIONS = 2;
    public static final int DEFAULT_PARALLELISM = 1;

    static final String ID = "argon2id";
    private static final int VERSION = Argon2Parameters.ARGON2_VERSION_13; // 0x13 = 19, the "v=19" in the string
    private static final int SALT_LENGTH = 16;
    private static final int HASH_LENGTH = 32;

    private final int memoryKiB;
    private final int iterations;
    private final int parallelism;

    public Argon2id() {
        this(DEFAULT_MEMORY_KIB, DEFAULT_ITERATIONS, DEFAULT_PARALLELISM);
    }

    public Argon2id(int memoryKiB, int iterations, int parallelism) {
        if (parallelism < 1 || iterations < 1 || memoryKiB < 8 * parallelism) {
            throw new IllegalArgumentException("bad Argon2 parameters m=" + memoryKiB + " t=" + iterations
                    + " p=" + parallelism + " (memory must be at least 8 KiB per lane)");
        }
        this.memoryKiB = memoryKiB;
        this.iterations = iterations;
        this.parallelism = parallelism;
    }

    /**
     * Raw Argon2id with every RFC 9106 input.
     *
     * @param secret         optional pepper, or {@code null}
     * @param associatedData optional associated data, or {@code null}
     */
    public static byte[] derive(byte[] password, byte[] salt, int memoryKiB, int iterations, int parallelism,
                                int length, byte[] secret, byte[] associatedData) {
        Argon2Parameters.Builder builder = new Argon2Parameters.Builder(Argon2Parameters.ARGON2_id)
                .withVersion(VERSION)
                .withMemoryAsKB(memoryKiB)
                .withIterations(iterations)
                .withParallelism(parallelism)
                .withSalt(salt);
        if (secret != null) {
            builder.withSecret(secret);
        }
        if (associatedData != null) {
            builder.withAdditional(associatedData);
        }
        Argon2BytesGenerator generator = new Argon2BytesGenerator();
        generator.init(builder.build());
        byte[] out = new byte[length];
        generator.generateBytes(password, out);
        return out;
    }

    @Override
    public String hash(char[] password) {
        byte[] salt = Bytes.random(SALT_LENGTH);
        byte[] hash = deriveFromChars(password, salt, memoryKiB, iterations, parallelism, HASH_LENGTH);
        return new PhcString(ID, VERSION, params(memoryKiB, iterations, parallelism), salt, hash).toString();
    }

    @Override
    public boolean verify(char[] password, String encoded) {
        PhcString stored = PhcString.parse(encoded);
        if (!ID.equals(stored.id()) || stored.version() == null || stored.version() != VERSION) {
            return false;
        }
        byte[] expected = stored.hash();
        byte[] actual = deriveFromChars(password, stored.salt(),
                stored.intParam("m"), stored.intParam("t"), stored.intParam("p"), expected.length);
        return MessageDigest.isEqual(actual, expected);
    }

    @Override
    public boolean needsRehash(String encoded) {
        PhcString stored = PhcString.parse(encoded);
        return stored.intParam("m") < memoryKiB || stored.intParam("t") < iterations
                || stored.intParam("p") < parallelism;
    }

    private static byte[] deriveFromChars(char[] password, byte[] salt, int memoryKiB, int iterations,
                                          int parallelism, int length) {
        byte[] passwordBytes = toUtf8(password);
        try {
            return derive(passwordBytes, salt, memoryKiB, iterations, parallelism, length, null, null);
        } finally {
            Arrays.fill(passwordBytes, (byte) 0);
        }
    }

    private static Map<String, String> params(int memoryKiB, int iterations, int parallelism) {
        Map<String, String> params = new LinkedHashMap<>();
        params.put("m", String.valueOf(memoryKiB));
        params.put("t", String.valueOf(iterations));
        params.put("p", String.valueOf(parallelism));
        return params;
    }

    private static byte[] toUtf8(char[] password) {
        var buffer = StandardCharsets.UTF_8.encode(CharBuffer.wrap(password));
        byte[] bytes = new byte[buffer.remaining()];
        buffer.get(bytes);
        return bytes;
    }
}
