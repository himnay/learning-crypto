package com.org.learning.crypto.symmetric.aes.cbc;

import com.org.learning.crypto.common.Bytes;

import java.io.ByteArrayOutputStream;
import java.util.Arrays;
import java.util.function.Predicate;

/**
 * Vaudenay's padding-oracle attack (2002): decrypts AES-CBC with no key, using only a yes/no "was the padding
 * valid?" answer.
 *
 * <p>For each ciphertext block C with predecessor P (the IV for the first block), the server computes
 * {@code plaintext = D(C) ⊕ P}. The attacker sends {@code P' ‖ C} with a forged P' and works on the last byte
 * first: try all 256 values of {@code P'[15]}; the one the server accepts makes the decrypted byte {@code 0x01},
 * valid padding, so {@code D(C)[15] = P'[15] ⊕ 0x01}. Then set the known bytes to produce {@code 0x02 0x02} and
 * search byte 14, and so on. At most 256 queries per byte, about 128 on average. Finally
 * {@code plaintext = D(C) ⊕ P}.
 *
 * <p>Fix: authenticate before you decrypt (AES-GCM, or encrypt-then-MAC), and never let errors or timing differ by
 * failure cause.
 */
public final class PaddingOracleAttack {

    private static final int BLOCK = 16;

    private PaddingOracleAttack() {
    }

    /**
     * @param message an {@code IV ‖ ciphertext} message captured from the wire
     * @param oracle  answers whether a submitted {@code IV ‖ ciphertext} has valid padding
     * @return the plaintext, recovered without the key
     */
    public static byte[] decrypt(byte[] message, Predicate<byte[]> oracle) {
        if (message.length < 2 * BLOCK || message.length % BLOCK != 0) {
            throw new IllegalArgumentException("need IV ‖ at least one whole ciphertext block");
        }
        ByteArrayOutputStream padded = new ByteArrayOutputStream();
        for (int offset = BLOCK; offset < message.length; offset += BLOCK) {
            byte[] previous = Arrays.copyOfRange(message, offset - BLOCK, offset);
            byte[] target = Arrays.copyOfRange(message, offset, offset + BLOCK);
            byte[] intermediate = recoverIntermediate(target, oracle); // D(K, target), without K
            padded.writeBytes(Bytes.xor(intermediate, previous));
        }
        return Pkcs7Padding.unpad(padded.toByteArray(), BLOCK);
    }

    /** Recovers {@code D(K, target)} byte by byte, from the last byte to the first. */
    private static byte[] recoverIntermediate(byte[] target, Predicate<byte[]> oracle) {
        byte[] intermediate = new byte[BLOCK];
        for (int position = BLOCK - 1; position >= 0; position--) {
            int padValue = BLOCK - position;
            byte[] forged = new byte[BLOCK];
            for (int known = position + 1; known < BLOCK; known++) {
                forged[known] = (byte) (intermediate[known] ^ padValue); // make the known tail decrypt to padValue
            }
            intermediate[position] = (byte) (findAcceptedByte(forged, position, target, oracle) ^ padValue);
        }
        return intermediate;
    }

    private static int findAcceptedByte(byte[] forged, int position, byte[] target, Predicate<byte[]> oracle) {
        for (int guess = 0; guess < 256; guess++) {
            forged[position] = (byte) guess;
            if (!oracle.test(Bytes.concat(forged, target))) {
                continue;
            }
            if (position == BLOCK - 1 && !confirmLastByte(forged, target, oracle)) {
                continue; // the padding was a lucky "02 02" (or longer), not the "01" we were looking for
            }
            return guess;
        }
        throw new IllegalStateException("the oracle accepted no value: it is not a CBC padding oracle");
    }

    /** Changes the second-to-last byte: real 0x01 padding stays valid, an accidental 0x02 0x02 does not. */
    private static boolean confirmLastByte(byte[] forged, byte[] target, Predicate<byte[]> oracle) {
        forged[BLOCK - 2] ^= 1;
        boolean stillValid = oracle.test(Bytes.concat(forged, target));
        forged[BLOCK - 2] ^= 1;
        return stillValid;
    }
}
