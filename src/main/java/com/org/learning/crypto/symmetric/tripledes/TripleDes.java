package com.org.learning.crypto.symmetric.tripledes;

import com.org.learning.crypto.common.Bytes;
import com.org.learning.crypto.common.CryptoException;
import com.org.learning.crypto.symmetric.SymmetricCipher;

import javax.crypto.Cipher;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.security.GeneralSecurityException;
import java.util.Arrays;

/**
 * Triple DES (TDEA, "DESede") in CBC mode through the JDK. <b>Obsolete.</b>
 *
 * <p>DES three times in encrypt-decrypt-encrypt order: {@code C = E(K3, D(K2, E(K1, P)))}, with a 24-byte key
 * K1 ‖ K2 ‖ K3.
 * <ul>
 *   <li>Three independent keys: 168 key bits but about 112 bits of security, because meet-in-the-middle attacks
 *       cut it down (which is also why "double DES" was never used).</li>
 *   <li>K1 = K3: about 80 bits of security.</li>
 *   <li>K1 = K2 = K3: the middle decryption cancels the first encryption, leaving single DES. That was the point
 *       of EDE: 3DES hardware could still talk to DES systems.</li>
 *   <li>Same 64-bit block as DES, so Sweet32 (2016) applies: birthday collisions after about 32 GiB under one key
 *       recovered HTTPS cookies.</li>
 * </ul>
 * NIST disallowed 3DES for encryption after 31 December 2023 (SP 800-131A Rev. 2); decrypting old data is still
 * allowed. It lingers in payment systems.
 */
public final class TripleDes implements SymmetricCipher {

    public static final String TRANSFORMATION = "DESede/CBC/PKCS5Padding";
    public static final int KEY_BYTES = 24;
    public static final int BLOCK_BYTES = 8;

    private final SecretKeySpec key;

    public TripleDes(byte[] key) {
        this.key = keySpec(key);
    }

    /** One raw 8-byte block through 3DES (ECB, no padding): the primitive, for test vectors and demos. */
    public static byte[] encryptBlock(byte[] key, byte[] block) {
        try {
            Cipher cipher = Cipher.getInstance("DESede/ECB/NoPadding");
            cipher.init(Cipher.ENCRYPT_MODE, keySpec(key));
            return cipher.doFinal(block);
        } catch (GeneralSecurityException e) {
            throw new CryptoException("3DES block encryption failed", e);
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
            throw new CryptoException("3DES failed", e);
        }
    }

    private static SecretKeySpec keySpec(byte[] key) {
        if (key.length != KEY_BYTES) {
            throw new IllegalArgumentException("3DES keys are 24 bytes (K1 ‖ K2 ‖ K3), got " + key.length);
        }
        return new SecretKeySpec(key, "DESede");
    }
}
