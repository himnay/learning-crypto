package com.org.learning.crypto.symmetric.des;

import com.org.learning.crypto.common.Bytes;
import com.org.learning.crypto.common.CryptoException;
import com.org.learning.crypto.symmetric.SymmetricCipher;

import javax.crypto.Cipher;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.security.GeneralSecurityException;
import java.util.Arrays;

/**
 * DES (FIPS 46, 1977) in CBC mode through the JDK. <b>Obsolete: brute-forceable.</b>
 *
 * <ul>
 *   <li>64-bit block, 16-round Feistel network.</li>
 *   <li>An 8-byte key, of which only 56 bits count: the lowest bit of every byte is a parity bit that the cipher
 *       ignores. 2^56 keys fell to EFF's "Deep Crack" machine in 56 hours in 1998; today's FPGA and GPU rigs take
 *       hours or less. NIST withdrew the standard in 2005.</li>
 *   <li>Four <i>weak keys</i> (such as {@code 0101010101010101}) make encryption its own inverse:
 *       encrypting twice returns the plaintext.</li>
 * </ul>
 * It survives only inside Triple DES and in old systems; see {@code TripleDes}.
 */
public final class Des implements SymmetricCipher {

    public static final String TRANSFORMATION = "DES/CBC/PKCS5Padding";
    public static final int KEY_BYTES = 8;
    public static final int BLOCK_BYTES = 8;

    private final SecretKeySpec key;

    public Des(byte[] key) {
        this.key = keySpec(key);
    }

    /** One raw 8-byte block through DES (ECB, no padding): the primitive, for test vectors and demos. */
    public static byte[] encryptBlock(byte[] key, byte[] block) {
        try {
            Cipher cipher = Cipher.getInstance("DES/ECB/NoPadding");
            cipher.init(Cipher.ENCRYPT_MODE, keySpec(key));
            return cipher.doFinal(block);
        } catch (GeneralSecurityException e) {
            throw new CryptoException("DES block encryption failed", e);
        }
    }

    @Override
    public String algorithm() {
        return TRANSFORMATION;
    }

    @Override
    public byte[] encrypt(byte[] plaintext) {
        byte[] iv = Bytes.random(BLOCK_BYTES);
        return Bytes.concat(iv, run(Cipher.ENCRYPT_MODE, iv, plaintext));
    }

    @Override
    public byte[] decrypt(byte[] message) {
        if (message.length < 2 * BLOCK_BYTES || message.length % BLOCK_BYTES != 0) {
            throw new CryptoException("not an IV ‖ ciphertext message");
        }
        return run(Cipher.DECRYPT_MODE, Arrays.copyOfRange(message, 0, BLOCK_BYTES),
                Arrays.copyOfRange(message, BLOCK_BYTES, message.length));
    }

    private byte[] run(int mode, byte[] iv, byte[] input) {
        try {
            Cipher cipher = Cipher.getInstance(TRANSFORMATION);
            cipher.init(mode, key, new IvParameterSpec(iv));
            return cipher.doFinal(input);
        } catch (GeneralSecurityException e) {
            throw new CryptoException("DES failed", e);
        }
    }

    private static SecretKeySpec keySpec(byte[] key) {
        if (key.length != KEY_BYTES) {
            throw new IllegalArgumentException("DES keys are 8 bytes (56 key bits + 8 parity bits), got " + key.length);
        }
        return new SecretKeySpec(key, "DES");
    }
}
