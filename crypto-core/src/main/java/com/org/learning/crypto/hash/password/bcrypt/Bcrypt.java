package com.org.learning.crypto.hash.password.bcrypt;

import com.org.learning.crypto.common.Bytes;
import com.org.learning.crypto.hash.password.PasswordHasher;
import org.bouncycastle.crypto.generators.OpenBSDBCrypt;

import java.nio.CharBuffer;
import java.nio.charset.StandardCharsets;

/**
 * bcrypt (Provos and Mazières, 1999), through Bouncy Castle. Built on Blowfish's expensive key schedule, run
 * 2^cost times. It needs 4 KiB of fast memory per guess, which hampers GPUs a little; it is not memory-hard the
 * way scrypt and Argon2 are.
 *
 * <p>Format: {@code $2b$10$} + 22 characters of salt + 31 characters of hash, in bcrypt's own Base64 alphabet.
 *
 * <p><b>Gotcha: only the first 72 bytes of the password count.</b> Bouncy Castle silently truncates, so two
 * passwords that share their first 72 bytes verify against each other's hash. Spring Security shipped exactly
 * that bug as CVE-2025-22228 and now rejects longer passwords (fixed in 6.3.8 and 6.4.4, March 2025); this
 * class does the same. With multi-byte UTF-8 characters, 72 bytes can be as few as 18 characters.
 */
public final class Bcrypt implements PasswordHasher {

    /** OWASP minimum work factor (as of 2026). Each +1 doubles the time; 12 is a common production choice. */
    public static final int DEFAULT_COST = 10;

    /** bcrypt reads at most this many bytes of the (UTF-8) password. */
    public static final int MAX_PASSWORD_BYTES = 72;

    private final int cost;

    public Bcrypt() {
        this(DEFAULT_COST);
    }

    public Bcrypt(int cost) {
        if (cost < 4 || cost > 31) {
            throw new IllegalArgumentException("bcrypt cost must be 4..31, got " + cost);
        }
        this.cost = cost;
    }

    @Override
    public String hash(char[] password) {
        if (utf8Length(password) > MAX_PASSWORD_BYTES) {
            throw new IllegalArgumentException("bcrypt only uses the first 72 bytes of a password; refusing a longer one");
        }
        return OpenBSDBCrypt.generate("2b", password, Bytes.random(16), cost);
    }

    @Override
    public boolean verify(char[] password, String encoded) {
        if (utf8Length(password) > MAX_PASSWORD_BYTES) {
            return false; // could never have been hashed by this class
        }
        return OpenBSDBCrypt.checkPassword(encoded, password);
    }

    /** Reads the cost from {@code $2b$NN$...}. */
    @Override
    public boolean needsRehash(String encoded) {
        return Integer.parseInt(encoded.substring(4, 6)) < cost;
    }

    static int utf8Length(char[] password) {
        return StandardCharsets.UTF_8.encode(CharBuffer.wrap(password)).remaining();
    }
}
