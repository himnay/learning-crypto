package com.org.learning.crypto.hash.keyed.cmac;

import com.org.learning.crypto.common.Bytes;
import com.org.learning.crypto.symmetric.aes.AesBlock;

import java.util.Arrays;

/**
 * Why raw CBC-MAC needed CMAC's fix. CBC-MAC of a one-block message m is t = AES(K, m). Given two one-block
 * messages and their tags, (m1, t1) and (m2, t2), the two-block message m1 ‖ (m2 ⊕ t1) has the tag
 * <pre>
 *   AES(K, AES(K, m1) ⊕ m2 ⊕ t1) = AES(K, t1 ⊕ m2 ⊕ t1) = AES(K, m2) = t2
 * </pre>
 * so an attacker who never had the key has a valid tag for a message the key holder never authenticated.
 *
 * <p>The trick needs a tag to equal the chaining value the next block would see. CMAC XORs a secret subkey into
 * the last block before encrypting, so its tag for m1 is AES(K, m1 ⊕ K1), not AES(K, m1): the published tag no
 * longer reveals the internal chaining value, and the same forgery built from CMAC tags fails (see the tests).
 */
public final class CbcMacForgery {

    private static final int BLOCK = AesBlock.BLOCK_BYTES;

    private CbcMacForgery() {
    }

    /** Raw CBC-MAC (zero IV, no length prefix, no subkey) of a whole number of blocks: the insecure original. */
    public static byte[] rawCbcMac(byte[] key, byte[] message) {
        if (message.length == 0 || message.length % BLOCK != 0) {
            throw new IllegalArgumentException("raw CBC-MAC needs a whole number of 16-byte blocks");
        }
        AesBlock aes = new AesBlock(key);
        byte[] chain = new byte[BLOCK];
        for (int offset = 0; offset < message.length; offset += BLOCK) {
            chain = aes.encrypt(Bytes.xor(chain, Arrays.copyOfRange(message, offset, offset + BLOCK)));
        }
        return chain;
    }

    /** The forged message m1 ‖ (m2 ⊕ t1), built from public values only; its raw CBC-MAC tag is t2. */
    public static byte[] forge(byte[] m1, byte[] t1, byte[] m2) {
        return Bytes.concat(m1, Bytes.xor(m2, t1));
    }
}
