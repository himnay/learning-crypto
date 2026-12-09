package com.org.learning.crypto.symmetric.aes.ctr;

import com.org.learning.crypto.symmetric.aes.AesFromScratch;

/**
 * CTR mode built by hand on {@link AesFromScratch}. The whole mode fits in one loop:
 * <pre>
 *   keystream block i = AES(K, counterBlock + i)
 *   output            = input ⊕ keystream          (encryption and decryption are the same operation)
 * </pre>
 * The counter block is incremented as one 128-bit big-endian number, exactly as the JDK does, so the output
 * matches {@code AES/CTR/NoPadding} byte for byte. Only the AES encrypt direction is ever used.
 */
public final class CtrFromScratch {

    private static final int BLOCK = AesFromScratch.BLOCK_BYTES;

    private CtrFromScratch() {
    }

    /** Encrypts or decrypts {@code input}; the last block may be partial (no padding needed). */
    public static byte[] apply(byte[] key, byte[] initialCounterBlock, byte[] input) {
        if (initialCounterBlock.length != BLOCK) {
            throw new IllegalArgumentException("the counter block is 16 bytes, got " + initialCounterBlock.length);
        }
        AesFromScratch aes = new AesFromScratch(key);
        byte[] counter = initialCounterBlock.clone();
        byte[] out = new byte[input.length];
        for (int offset = 0; offset < input.length; offset += BLOCK) {
            byte[] keystream = aes.encryptBlock(counter);
            int length = Math.min(BLOCK, input.length - offset);
            for (int i = 0; i < length; i++) {
                out[offset + i] = (byte) (input[offset + i] ^ keystream[i]);
            }
            increment(counter);
        }
        return out;
    }

    /** Adds one to the 16-byte big-endian counter, carrying from the last byte toward the first. */
    static void increment(byte[] counter) {
        for (int i = counter.length - 1; i >= 0; i--) {
            if (++counter[i] != 0) {
                return;
            }
        }
    }
}
