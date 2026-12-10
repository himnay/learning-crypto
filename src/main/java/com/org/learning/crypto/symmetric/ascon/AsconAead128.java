package com.org.learning.crypto.symmetric.ascon;

import com.org.learning.crypto.common.Bytes;
import com.org.learning.crypto.common.CryptoException;
import com.org.learning.crypto.symmetric.AeadCipher;
import org.bouncycastle.crypto.InvalidCipherTextException;
import org.bouncycastle.crypto.engines.AsconAEAD128;
import org.bouncycastle.crypto.params.AEADParameters;
import org.bouncycastle.crypto.params.KeyParameter;

import java.util.Arrays;

/**
 * Ascon-AEAD128 (NIST SP 800-232, August 2025), through Bouncy Castle: the winner of NIST's lightweight
 * cryptography competition (2023) and now the U.S. standard for constrained devices such as sensors, RFID tags,
 * medical implants and car ECUs, where AES-GCM costs too much chip area or energy. It was also the CAESAR
 * competition's first choice for lightweight use (2019).
 *
 * <p>A sponge, like SHA-3, but over a small 320-bit state of five 64-bit words, with a permutation of only XOR,
 * AND, NOT and rotations: cheap in hardware and naturally constant-time. Key, nonce and tag are all 16 bytes. The
 * key is mixed in again at the end, so recovering one internal state does not directly give away the key. The same permutation also
 * gives a hash (Ascon-Hash256) and an XOF (Ascon-XOF128). Not in the JDK (as of Java 27).
 */
public final class AsconAead128 implements AeadCipher {

    public static final int KEY_LENGTH = 16;
    static final int NONCE_LENGTH = 16;
    static final int TAG_BITS = 128;

    private final byte[] key;

    public AsconAead128(byte[] key) {
        if (key.length != KEY_LENGTH) {
            throw new IllegalArgumentException("Ascon-AEAD128 keys are 16 bytes, got " + key.length);
        }
        this.key = key.clone();
    }

    @Override
    public String algorithm() {
        return "Ascon-AEAD128";
    }

    @Override
    public byte[] encrypt(byte[] plaintext, byte[] associatedData) {
        byte[] nonce = Bytes.random(NONCE_LENGTH);
        return Bytes.concat(nonce, encrypt(plaintext, associatedData, nonce));
    }

    @Override
    public byte[] decrypt(byte[] message, byte[] associatedData) {
        if (message.length < NONCE_LENGTH + TAG_BITS / 8) {
            throw new CryptoException("message shorter than nonce + tag");
        }
        byte[] nonce = Arrays.copyOf(message, NONCE_LENGTH);
        return run(false, nonce, associatedData, Arrays.copyOfRange(message, NONCE_LENGTH, message.length));
    }

    /** {@code ciphertext ‖ tag} under a caller-chosen nonce; package-private for the official test vectors. */
    byte[] encrypt(byte[] plaintext, byte[] associatedData, byte[] nonce) {
        return run(true, nonce, associatedData, plaintext);
    }

    private byte[] run(boolean encrypt, byte[] nonce, byte[] associatedData, byte[] input) {
        AsconAEAD128 ascon = new AsconAEAD128();
        ascon.init(encrypt, new AEADParameters(new KeyParameter(key), TAG_BITS, nonce, associatedData));
        byte[] out = new byte[ascon.getOutputSize(input.length)];
        int length = ascon.processBytes(input, 0, input.length, out, 0);
        try {
            length += ascon.doFinal(out, length);
        } catch (InvalidCipherTextException e) {
            throw new CryptoException("Ascon-AEAD128 authentication failed", e);
        }
        return Arrays.copyOf(out, length);
    }
}
