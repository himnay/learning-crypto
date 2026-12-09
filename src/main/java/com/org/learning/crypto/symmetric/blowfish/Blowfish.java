package com.org.learning.crypto.symmetric.blowfish;

import com.org.learning.crypto.common.Bytes;
import com.org.learning.crypto.common.CryptoException;
import com.org.learning.crypto.symmetric.SymmetricCipher;

import javax.crypto.Cipher;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.security.GeneralSecurityException;
import java.util.Arrays;

/**
 * Blowfish (Schneier, 1993) in CBC mode through the JDK. <b>Legacy: use AES or ChaCha20.</b>
 *
 * <ul>
 *   <li>16-round Feistel network with key-dependent S-boxes; keys of 32 to 448 bits.</li>
 *   <li>Its key schedule is deliberately slow (it encrypts its own tables 521 times). That makes rekeying
 *       expensive, and it is exactly what bcrypt exploits for password hashing.</li>
 *   <li>The problem is the <b>64-bit block</b>: after about 2^32 blocks (32 GiB) under one key, birthday
 *       collisions between ciphertext blocks leak plaintext XORs (Sweet32, 2016). No full-round break exists;
 *       Schneier himself recommends Twofish or AES instead.</li>
 * </ul>
 */
public final class Blowfish implements SymmetricCipher {

    public static final String TRANSFORMATION = "Blowfish/CBC/PKCS5Padding";
    public static final int BLOCK_BYTES = 8;

    private final SecretKeySpec key;

    /** @param key 4 to 56 bytes (32 to 448 bits) */
    public Blowfish(byte[] key) {
        this.key = keySpec(key);
    }

    /** One raw 8-byte block through Blowfish (ECB, no padding): the primitive, for test vectors. */
    public static byte[] encryptBlock(byte[] key, byte[] block) {
        try {
            Cipher cipher = Cipher.getInstance("Blowfish/ECB/NoPadding");
            cipher.init(Cipher.ENCRYPT_MODE, keySpec(key));
            return cipher.doFinal(block);
        } catch (GeneralSecurityException e) {
            throw new CryptoException("Blowfish block encryption failed", e);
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
            throw new CryptoException("Blowfish failed", e);
        }
    }

    private static SecretKeySpec keySpec(byte[] key) {
        if (key.length < 4 || key.length > 56) {
            throw new IllegalArgumentException("Blowfish keys are 4..56 bytes (32..448 bits), got " + key.length);
        }
        return new SecretKeySpec(key, "Blowfish");
    }
}
