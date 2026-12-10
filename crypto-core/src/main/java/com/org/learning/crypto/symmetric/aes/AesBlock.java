package com.org.learning.crypto.symmetric.aes;

import com.org.learning.crypto.common.CryptoException;

import javax.crypto.Cipher;
import javax.crypto.spec.SecretKeySpec;
import java.security.GeneralSecurityException;

/**
 * The bare AES permutation, one 16-byte block at a time, for the modes this repository builds by hand on top of
 * it: CMAC, XTS, SIV and key wrap. It goes through the JDK ({@code AES/ECB/NoPadding} on exactly one block), so it
 * uses AES-NI and is constant-time, unlike the table-based {@link AesFromScratch}. ECB on a single block <i>is</i>
 * the AES permutation; ECB is only dangerous as a mode for whole messages.
 *
 * <p>Not thread-safe (it holds two {@link Cipher} objects): create one per operation.
 */
public final class AesBlock {

    public static final int BLOCK_BYTES = 16;

    private final Cipher encryptor;
    private final Cipher decryptor;

    /** @param key 16, 24 or 32 bytes */
    public AesBlock(byte[] key) {
        if (key.length != 16 && key.length != 24 && key.length != 32) {
            throw new IllegalArgumentException("AES keys are 16, 24 or 32 bytes, got " + key.length);
        }
        try {
            SecretKeySpec spec = new SecretKeySpec(key, "AES");
            encryptor = Cipher.getInstance("AES/ECB/NoPadding");
            encryptor.init(Cipher.ENCRYPT_MODE, spec);
            decryptor = Cipher.getInstance("AES/ECB/NoPadding");
            decryptor.init(Cipher.DECRYPT_MODE, spec);
        } catch (GeneralSecurityException e) {
            throw new CryptoException("every JDK must ship AES", e);
        }
    }

    public byte[] encrypt(byte[] block) {
        return run(encryptor, block);
    }

    public byte[] decrypt(byte[] block) {
        return run(decryptor, block);
    }

    private static byte[] run(Cipher cipher, byte[] block) {
        if (block.length != BLOCK_BYTES) {
            throw new IllegalArgumentException("AES blocks are 16 bytes, got " + block.length);
        }
        try {
            return cipher.doFinal(block);
        } catch (GeneralSecurityException e) {
            throw new CryptoException("AES block operation failed", e);
        }
    }
}
