package com.org.learning.crypto.symmetric;

/**
 * Symmetric encryption: the same secret key encrypts and decrypts. Fast (AES-NI reaches several GB/s per core),
 * but both sides must already share the key, which is the key distribution problem. TLS solves it by agreeing the
 * key with an asymmetric (EC)DHE exchange, then switching to a symmetric AEAD for the data.
 *
 * <p>Every implementation returns a self-contained message, {@code IV/nonce ‖ ciphertext} (plus the tag for
 * AEADs), because the receiver needs the IV to decrypt. The IV is not secret; it must be unique (and for CBC and
 * CFB unpredictable) per message.
 */
public interface SymmetricCipher {

    /** The algorithm, as a JCA transformation where one exists, for example {@code AES/GCM/NoPadding}. */
    String algorithm();

    /** Encrypts with a fresh IV/nonce and returns {@code IV ‖ ciphertext}. */
    byte[] encrypt(byte[] plaintext);

    /** Decrypts a message produced by {@link #encrypt}. */
    byte[] decrypt(byte[] message);
}
