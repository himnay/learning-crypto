package com.org.learning.crypto.symmetric.aes.kw;

import com.org.learning.crypto.common.CryptoException;

import javax.crypto.Cipher;
import javax.crypto.spec.SecretKeySpec;
import java.security.GeneralSecurityException;

/**
 * AES Key Wrap (RFC 3394, NIST SP 800-38F "KW") and Key Wrap with Padding (RFC 5649, "KWP"), through the JDK:
 * a deterministic authenticated encryption made for one job, encrypting a key under another key (a KEK).
 * It needs no IV or nonce, because the data is itself a random key with no patterns to hide, and it adds only
 * 8 bytes, a fixed check value that unwrapping verifies.
 *
 * <p>Where: envelope encryption (a data key wrapped by a master key in a KMS or HSM), PKCS#11 {@code C_WrapKey},
 * JWE {@code A256KW}, CMS/S-MIME and key backups. KW needs a whole number of 8-byte blocks, at least 16 bytes;
 * KWP takes any length. {@link AesKeyWrapFromScratch} shows the algorithm.
 */
public final class AesKeyWrap {

    private AesKeyWrap() {
    }

    /** RFC 3394: {@code key} must be a multiple of 8 bytes, at least 16. The output is 8 bytes longer. */
    public static byte[] wrap(byte[] kek, byte[] key) {
        return run("AES/KW/NoPadding", Cipher.ENCRYPT_MODE, kek, key);
    }

    /** Throws {@link CryptoException} if the KEK is wrong or the wrapped key was changed. */
    public static byte[] unwrap(byte[] kek, byte[] wrapped) {
        return run("AES/KW/NoPadding", Cipher.DECRYPT_MODE, kek, wrapped);
    }

    /** RFC 5649: any length from 1 byte; the output is padded to a multiple of 8, plus 8. */
    public static byte[] wrapWithPadding(byte[] kek, byte[] key) {
        return run("AES/KWP/NoPadding", Cipher.ENCRYPT_MODE, kek, key);
    }

    public static byte[] unwrapWithPadding(byte[] kek, byte[] wrapped) {
        return run("AES/KWP/NoPadding", Cipher.DECRYPT_MODE, kek, wrapped);
    }

    private static byte[] run(String transformation, int mode, byte[] kek, byte[] input) {
        try {
            Cipher cipher = Cipher.getInstance(transformation);
            cipher.init(mode, new SecretKeySpec(kek, "AES"));
            return cipher.doFinal(input);
        } catch (GeneralSecurityException e) {
            throw new CryptoException(transformation + (mode == Cipher.ENCRYPT_MODE ? " wrap" : " unwrap")
                    + " failed", e);
        }
    }
}
