package com.org.learning.crypto.symmetric.aes.ctr;

import com.org.learning.crypto.common.Bytes;
import com.org.learning.crypto.common.CryptoException;
import com.org.learning.crypto.symmetric.SymmetricCipher;
import com.org.learning.crypto.symmetric.aes.AesKeys;

import javax.crypto.Cipher;
import javax.crypto.SecretKey;
import javax.crypto.spec.IvParameterSpec;
import java.security.GeneralSecurityException;
import java.util.Arrays;

/**
 * AES in CTR (Counter) mode: encrypt a counter to make a keystream, {@code Cᵢ = Pᵢ ⊕ AES(K, nonce ‖ counter + i)}.
 * The building block of GCM. {@link CtrFromScratch} spells it out.
 *
 * <ul>
 *   <li>Fully parallel in both directions, random access (decrypt block i alone), no padding.</li>
 *   <li>The 16-byte counter block here is a random 12-byte nonce followed by a 4-byte block counter starting at
 *       0, so one message can be up to 2^32 blocks (64 GiB).</li>
 *   <li><b>Never reuse a nonce with the same key</b>: equal keystreams give {@code C₁ ⊕ C₂ = P₁ ⊕ P₂}.</li>
 *   <li>No integrity and perfectly malleable: flip ciphertext bit i and plaintext bit i flips, nothing else
 *       changes. An attacker who knows the format can turn "amount=100" into "amount=900".</li>
 * </ul>
 */
public final class AesCtr implements SymmetricCipher {

    public static final String TRANSFORMATION = "AES/CTR/NoPadding";
    static final int NONCE_LENGTH = 12;
    static final int COUNTER_BLOCK_LENGTH = 16;

    private final SecretKey key;

    public AesCtr(SecretKey key) {
        this.key = AesKeys.requireAes(key);
    }

    @Override
    public String algorithm() {
        return TRANSFORMATION;
    }

    @Override
    public byte[] encrypt(byte[] plaintext) {
        byte[] counterBlock = Arrays.copyOf(Bytes.random(NONCE_LENGTH), COUNTER_BLOCK_LENGTH); // nonce ‖ 00000000
        return Bytes.concat(counterBlock, run(Cipher.ENCRYPT_MODE, counterBlock, plaintext));
    }

    @Override
    public byte[] decrypt(byte[] message) {
        if (message.length < COUNTER_BLOCK_LENGTH) {
            throw new CryptoException("message shorter than its counter block");
        }
        return run(Cipher.DECRYPT_MODE, Arrays.copyOfRange(message, 0, COUNTER_BLOCK_LENGTH),
                Arrays.copyOfRange(message, COUNTER_BLOCK_LENGTH, message.length));
    }

    /** One CTR pass from a caller-chosen initial counter block; package-private for known-answer tests. */
    byte[] run(int mode, byte[] initialCounterBlock, byte[] input) {
        try {
            Cipher cipher = Cipher.getInstance(TRANSFORMATION);
            cipher.init(mode, key, new IvParameterSpec(initialCounterBlock));
            return cipher.doFinal(input);
        } catch (GeneralSecurityException e) {
            throw new CryptoException("AES-CTR failed", e);
        }
    }
}
