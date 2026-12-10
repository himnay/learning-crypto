package com.org.learning.crypto.symmetric.aes.gcmsiv;

import com.org.learning.crypto.common.Bytes;
import com.org.learning.crypto.common.CryptoException;
import com.org.learning.crypto.symmetric.AeadCipher;
import org.bouncycastle.crypto.InvalidCipherTextException;
import org.bouncycastle.crypto.engines.AESEngine;
import org.bouncycastle.crypto.modes.GCMSIVBlockCipher;
import org.bouncycastle.crypto.params.AEADParameters;
import org.bouncycastle.crypto.params.KeyParameter;

import java.util.Arrays;

/**
 * AES-GCM-SIV (RFC 8452): a nonce-misuse-resistant AEAD, through Bouncy Castle (the JDK has none, as of Java 27).
 *
 * <p>SIV means "synthetic IV": the tag is computed first, from the plaintext and associated data (POLYVAL under
 * a per-nonce derived key), and then used as the CTR starting counter. Consequences:
 * <ul>
 *   <li>Reusing a nonce no longer leaks {@code P₁ ⊕ P₂} or the authentication key. The only leak is whether two
 *       messages (with the same nonce and associated data) were identical.</li>
 *   <li>Fresh keys are derived for every nonce, so far more messages can be encrypted under one key than with
 *       AES-GCM and random nonces.</li>
 *   <li>The price: two passes over the data, so encryption cannot stream, and it is somewhat slower.</li>
 * </ul>
 * Use it when nonce uniqueness is hard to guarantee: many machines sharing one key, VM snapshots, counters
 * that can reset.
 */
public final class AesGcmSiv implements AeadCipher {

    static final int NONCE_LENGTH = 12;
    static final int TAG_BITS = 128;

    private final byte[] key;

    /** @param key 16 or 32 bytes (RFC 8452 defines AES-128 and AES-256 only) */
    public AesGcmSiv(byte[] key) {
        if (key.length != 16 && key.length != 32) {
            throw new IllegalArgumentException("AES-GCM-SIV keys are 16 or 32 bytes, got " + key.length);
        }
        this.key = key.clone();
    }

    @Override
    public String algorithm() {
        return "AES-GCM-SIV";
    }

    @Override
    public byte[] encrypt(byte[] plaintext, byte[] associatedData) {
        byte[] nonce = Bytes.random(NONCE_LENGTH);
        return Bytes.concat(nonce, encrypt(plaintext, associatedData, nonce));
    }

    /** Encrypts under a caller-chosen nonce; package-private for known-answer tests and the nonce-reuse demo. */
    byte[] encrypt(byte[] plaintext, byte[] associatedData, byte[] nonce) {
        return run(true, nonce, associatedData, plaintext);
    }

    @Override
    public byte[] decrypt(byte[] message, byte[] associatedData) {
        if (message.length < NONCE_LENGTH + TAG_BITS / 8) {
            throw new CryptoException("message shorter than nonce + tag");
        }
        byte[] nonce = Arrays.copyOfRange(message, 0, NONCE_LENGTH);
        return run(false, nonce, associatedData, Arrays.copyOfRange(message, NONCE_LENGTH, message.length));
    }

    private byte[] run(boolean encrypt, byte[] nonce, byte[] associatedData, byte[] input) {
        GCMSIVBlockCipher cipher = new GCMSIVBlockCipher(AESEngine.newInstance());
        cipher.init(encrypt, new AEADParameters(new KeyParameter(key), TAG_BITS, nonce, associatedData));
        byte[] out = new byte[cipher.getOutputSize(input.length)];
        int length = cipher.processBytes(input, 0, input.length, out, 0);
        try {
            length += cipher.doFinal(out, length);
        } catch (InvalidCipherTextException e) {
            throw new CryptoException("AES-GCM-SIV authentication failed", e);
        }
        return Arrays.copyOf(out, length);
    }
}
