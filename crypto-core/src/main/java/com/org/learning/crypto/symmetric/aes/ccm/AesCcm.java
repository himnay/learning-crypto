package com.org.learning.crypto.symmetric.aes.ccm;

import com.org.learning.crypto.common.Bytes;
import com.org.learning.crypto.common.CryptoException;
import com.org.learning.crypto.symmetric.AeadCipher;
import org.bouncycastle.crypto.InvalidCipherTextException;
import org.bouncycastle.crypto.engines.AESEngine;
import org.bouncycastle.crypto.modes.CCMBlockCipher;
import org.bouncycastle.crypto.modes.CCMModeCipher;
import org.bouncycastle.crypto.params.AEADParameters;
import org.bouncycastle.crypto.params.KeyParameter;

import java.util.Arrays;

/**
 * AES-CCM (NIST SP 800-38C, RFC 3610): Counter with CBC-MAC, an AEAD made from AES alone. It computes a CBC-MAC
 * over a header block (nonce and message length), the associated data and the plaintext, then encrypts the
 * plaintext and the tag with AES-CTR. Putting the length in the first block is what fixes raw CBC-MAC's
 * variable-length forgery.
 *
 * <p>Where: TLS 1.3 ({@code TLS_AES_128_CCM_SHA256}), Wi-Fi WPA2/WPA3 (CCMP), Bluetooth LE, Zigbee and Thread,
 * and chips that have an AES engine but no GF(2¹²⁸) multiplier. It makes two passes and needs the message length up
 * front, so it cannot stream, and on desktop and server CPUs AES-GCM is faster.
 * The nonce is 7 to 13 bytes and the rest of a 15-byte field holds the message length, so a 12-byte nonce (as in
 * TLS) allows messages up to 16 MiB. Tags are 4 to 16 bytes (16 here). Not in the JDK (as of Java 27).
 */
public final class AesCcm implements AeadCipher {

    static final int NONCE_LENGTH = 12;

    private final byte[] key;
    private final int tagLength;

    /** AES-CCM with a 16-byte tag. */
    public AesCcm(byte[] key) {
        this(key, 16);
    }

    /** @param tagLength 4, 6, 8, 10, 12, 14 or 16 bytes; short tags only where every byte counts on the wire */
    public AesCcm(byte[] key, int tagLength) {
        if (key.length != 16 && key.length != 24 && key.length != 32) {
            throw new IllegalArgumentException("AES keys are 16, 24 or 32 bytes, got " + key.length);
        }
        if (tagLength < 4 || tagLength > 16 || tagLength % 2 != 0) {
            throw new IllegalArgumentException("CCM tags are 4, 6, ..., 16 bytes, got " + tagLength);
        }
        this.key = key.clone();
        this.tagLength = tagLength;
    }

    @Override
    public String algorithm() {
        return "AES/CCM/NoPadding";
    }

    @Override
    public byte[] encrypt(byte[] plaintext, byte[] associatedData) {
        byte[] nonce = Bytes.random(NONCE_LENGTH);
        return Bytes.concat(nonce, encrypt(plaintext, associatedData, nonce));
    }

    @Override
    public byte[] decrypt(byte[] message, byte[] associatedData) {
        if (message.length < NONCE_LENGTH + tagLength) {
            throw new CryptoException("message shorter than nonce + tag");
        }
        return decrypt(Arrays.copyOfRange(message, NONCE_LENGTH, message.length), associatedData,
                Arrays.copyOf(message, NONCE_LENGTH));
    }

    /** {@code ciphertext ‖ tag} under a caller-chosen nonce of 7 to 13 bytes; package-private for test vectors. */
    byte[] encrypt(byte[] plaintext, byte[] associatedData, byte[] nonce) {
        return run(true, nonce, associatedData, plaintext);
    }

    byte[] decrypt(byte[] ciphertextAndTag, byte[] associatedData, byte[] nonce) {
        return run(false, nonce, associatedData, ciphertextAndTag);
    }

    private byte[] run(boolean encrypt, byte[] nonce, byte[] associatedData, byte[] input) {
        CCMModeCipher ccm = CCMBlockCipher.newInstance(AESEngine.newInstance());
        ccm.init(encrypt, new AEADParameters(new KeyParameter(key), tagLength * 8, nonce, associatedData));
        byte[] out = new byte[ccm.getOutputSize(input.length)];
        int length = ccm.processBytes(input, 0, input.length, out, 0);
        try {
            length += ccm.doFinal(out, length);
        } catch (InvalidCipherTextException e) {
            throw new CryptoException("AES-CCM authentication failed", e);
        }
        return Arrays.copyOf(out, length);
    }
}
