package com.org.learning.crypto.hash.password;

/**
 * Password storage. Never a fast hash (MD5, SHA-1, SHA-256): GPUs compute billions of those per second. A
 * password hasher is <i>deliberately slow</i> (and, for scrypt and Argon2, memory-hard) and <i>salted</i> (a
 * random per-user value, so equal passwords get different hashes and precomputed tables are useless).
 *
 * <p>Passwords are {@code char[]}, not {@code String}, so the caller can wipe them after use; a String stays in
 * the heap until garbage collection.
 */
public interface PasswordHasher {

    /** Hashes with a fresh random salt. Returns a self-describing string: algorithm, parameters, salt, hash. */
    String hash(char[] password);

    /** Re-derives with the salt and parameters stored in {@code encoded} and compares in constant time. */
    boolean verify(char[] password, String encoded);

    /**
     * True when {@code encoded} was made with weaker parameters than this hasher uses. Check it after a
     * successful login, while the plaintext password is at hand, and store a fresh hash: that is how stored
     * hashes get stronger over time without a password reset.
     */
    boolean needsRehash(String encoded);
}
