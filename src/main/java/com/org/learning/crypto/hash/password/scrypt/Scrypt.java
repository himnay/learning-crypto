package com.org.learning.crypto.hash.password.scrypt;

import com.org.learning.crypto.common.Bytes;
import com.org.learning.crypto.hash.password.PasswordHasher;
import com.org.learning.crypto.hash.password.PhcString;
import org.bouncycastle.crypto.generators.SCrypt;

import java.nio.CharBuffer;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * scrypt (Percival 2009, RFC 7914), through Bouncy Castle: the first widely used <i>memory-hard</i> function.
 * It fills a table of N × r × 128 bytes and reads it back in a data-dependent order, so a cheaper attacker
 * with little memory must recompute, and memory, not compute, sets the price of every guess.
 *
 * <ul>
 *   <li>N: CPU/memory cost, a power of two; stored as ln = log2(N)</li>
 *   <li>r: block size (8 is standard); memory = 128 · N · r bytes</li>
 *   <li>p: parallelism; multiplies CPU work, not memory</li>
 * </ul>
 * Stored as {@code $scrypt$ln=17,r=8,p=1$<salt>$<hash>}, the same layout passlib uses.
 */
public final class Scrypt implements PasswordHasher {

    /** OWASP figure (as of 2026): N = 2^17, r = 8, p = 1, which uses 128 MiB per hash. */
    public static final int DEFAULT_LOG_N = 17;
    public static final int DEFAULT_R = 8;
    public static final int DEFAULT_P = 1;

    static final String ID = "scrypt";
    private static final int SALT_LENGTH = 16;
    private static final int HASH_LENGTH = 32;

    private final int logN;
    private final int r;
    private final int p;

    public Scrypt() {
        this(DEFAULT_LOG_N, DEFAULT_R, DEFAULT_P);
    }

    public Scrypt(int logN, int r, int p) {
        if (logN < 1 || logN > 30 || r < 1 || p < 1) {
            throw new IllegalArgumentException("bad scrypt parameters ln=" + logN + " r=" + r + " p=" + p);
        }
        this.logN = logN;
        this.r = r;
        this.p = p;
    }

    /** Raw scrypt, with the password as UTF-8. */
    public static byte[] derive(byte[] password, byte[] salt, int n, int r, int p, int length) {
        return SCrypt.generate(password, salt, n, r, p, length);
    }

    @Override
    public String hash(char[] password) {
        byte[] salt = Bytes.random(SALT_LENGTH);
        byte[] hash = deriveFromChars(password, salt, logN, r, p, HASH_LENGTH);
        return new PhcString(ID, null, params(logN, r, p), salt, hash).toString();
    }

    @Override
    public boolean verify(char[] password, String encoded) {
        PhcString stored = PhcString.parse(encoded);
        if (!ID.equals(stored.id())) {
            return false;
        }
        byte[] expected = stored.hash();
        byte[] actual = deriveFromChars(password, stored.salt(),
                stored.intParam("ln"), stored.intParam("r"), stored.intParam("p"), expected.length);
        return MessageDigest.isEqual(actual, expected);
    }

    @Override
    public boolean needsRehash(String encoded) {
        PhcString stored = PhcString.parse(encoded);
        return stored.intParam("ln") < logN || stored.intParam("r") < r || stored.intParam("p") < p;
    }

    private static byte[] deriveFromChars(char[] password, byte[] salt, int logN, int r, int p, int length) {
        byte[] passwordBytes = toUtf8(password);
        try {
            return derive(passwordBytes, salt, 1 << logN, r, p, length);
        } finally {
            Arrays.fill(passwordBytes, (byte) 0);
        }
    }

    private static Map<String, String> params(int logN, int r, int p) {
        Map<String, String> params = new LinkedHashMap<>();
        params.put("ln", String.valueOf(logN));
        params.put("r", String.valueOf(r));
        params.put("p", String.valueOf(p));
        return params;
    }

    private static byte[] toUtf8(char[] password) {
        var buffer = StandardCharsets.UTF_8.encode(CharBuffer.wrap(password));
        byte[] bytes = new byte[buffer.remaining()];
        buffer.get(bytes);
        return bytes;
    }
}
