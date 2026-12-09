package com.org.learning.crypto.symmetric.aes.cbc;

import com.org.learning.crypto.common.Bytes;
import com.org.learning.crypto.symmetric.aes.AesFromScratch;

import java.util.Arrays;

/**
 * CBC mode built by hand on {@link AesFromScratch} and {@link Pkcs7Padding}: nothing from the JDK's cipher stack.
 * It produces byte-for-byte what {@code AES/CBC/PKCS5Padding} does.
 * <pre>
 *   encrypt:  C₀ = IV,  Cᵢ = AES(K, Pᵢ ⊕ Cᵢ₋₁)      each block waits for the previous one: sequential
 *   decrypt:  Pᵢ = AES⁻¹(K, Cᵢ) ⊕ Cᵢ₋₁             needs only ciphertext blocks: parallel
 * </pre>
 */
public final class CbcFromScratch {

    private static final int BLOCK = AesFromScratch.BLOCK_BYTES;

    private CbcFromScratch() {
    }

    /** PKCS#7-pads, then CBC-encrypts. Returns the ciphertext without the IV. */
    public static byte[] encrypt(byte[] key, byte[] iv, byte[] plaintext) {
        return encryptBlocks(key, iv, Pkcs7Padding.pad(plaintext, BLOCK));
    }

    /** CBC-decrypts, then strips the PKCS#7 padding. */
    public static byte[] decrypt(byte[] key, byte[] iv, byte[] ciphertext) {
        return Pkcs7Padding.unpad(decryptBlocks(key, iv, ciphertext), BLOCK);
    }

    /** CBC over block-aligned data, with no padding. */
    public static byte[] encryptBlocks(byte[] key, byte[] iv, byte[] data) {
        requireAligned(data);
        AesFromScratch aes = new AesFromScratch(key);
        byte[] out = new byte[data.length];
        byte[] previous = iv.clone();
        for (int offset = 0; offset < data.length; offset += BLOCK) {
            byte[] block = Arrays.copyOfRange(data, offset, offset + BLOCK);
            previous = aes.encryptBlock(Bytes.xor(block, previous)); // the chaining
            System.arraycopy(previous, 0, out, offset, BLOCK);
        }
        return out;
    }

    public static byte[] decryptBlocks(byte[] key, byte[] iv, byte[] data) {
        requireAligned(data);
        AesFromScratch aes = new AesFromScratch(key);
        byte[] out = new byte[data.length];
        byte[] previous = iv.clone();
        for (int offset = 0; offset < data.length; offset += BLOCK) {
            byte[] block = Arrays.copyOfRange(data, offset, offset + BLOCK);
            System.arraycopy(Bytes.xor(aes.decryptBlock(block), previous), 0, out, offset, BLOCK);
            previous = block;
        }
        return out;
    }

    private static void requireAligned(byte[] data) {
        if (data.length % BLOCK != 0) {
            throw new IllegalArgumentException("CBC works on whole 16-byte blocks, got " + data.length + " bytes");
        }
    }
}
