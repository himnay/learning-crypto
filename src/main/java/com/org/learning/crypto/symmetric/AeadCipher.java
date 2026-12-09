package com.org.learning.crypto.symmetric;

/**
 * Authenticated Encryption with Associated Data (AEAD): encryption and integrity in one primitive. Decryption
 * checks a tag first and refuses to return anything if the ciphertext, nonce, tag or associated data changed,
 * which closes the whole class of padding-oracle and bit-flipping attacks that hit unauthenticated modes.
 *
 * <p>Associated data is authenticated but not encrypted: headers, record numbers, a user or tenant id, anything
 * the receiver must be sure belongs to this ciphertext. TLS 1.3 allows only AEADs (AES-GCM, ChaCha20-Poly1305).
 */
public interface AeadCipher extends SymmetricCipher {

    byte[] encrypt(byte[] plaintext, byte[] associatedData);

    /** Throws {@link com.org.learning.crypto.common.CryptoException} if authentication fails. */
    byte[] decrypt(byte[] message, byte[] associatedData);

    @Override
    default byte[] encrypt(byte[] plaintext) {
        return encrypt(plaintext, new byte[0]);
    }

    @Override
    default byte[] decrypt(byte[] message) {
        return decrypt(message, new byte[0]);
    }
}
