package com.org.learning.crypto.symmetric;

import com.org.learning.crypto.common.Bytes;
import com.org.learning.crypto.common.CryptoException;
import org.bouncycastle.crypto.BlockCipher;
import org.bouncycastle.crypto.InvalidCipherTextException;
import org.bouncycastle.crypto.modes.GCMBlockCipher;
import org.bouncycastle.crypto.modes.GCMModeCipher;
import org.bouncycastle.crypto.params.AEADParameters;
import org.bouncycastle.crypto.params.KeyParameter;

import java.util.Arrays;

/**
 * GCM over any 128-bit block cipher, through Bouncy Castle. GCM is a mode, not an AES feature: its security rests
 * only on the block cipher behaving like a random permutation, so the same code gives Camellia-GCM (RFC 6367, TLS),
 * SM4-GCM (RFC 8998, the TLS 1.3 ShangMi suites) or Twofish-GCM. A subclass supplies the cipher; the message is
 * {@code nonce ‖ ciphertext ‖ tag}, exactly as in {@code AesGcm}, with the same rule: never reuse a nonce under
 * one key.
 */
public abstract class BlockCipherGcm implements AeadCipher {

    public static final int NONCE_LENGTH = 12;
    public static final int TAG_BITS = 128;

    private final byte[] key;

    protected BlockCipherGcm(byte[] key) {
        this.key = key.clone();
    }

    /** A fresh engine of the subclass's block cipher; GCM needs a 128-bit block. */
    protected abstract BlockCipher newEngine();

    @Override
    public byte[] encrypt(byte[] plaintext, byte[] associatedData) {
        byte[] nonce = Bytes.random(NONCE_LENGTH);
        return Bytes.concat(nonce, run(true, nonce, associatedData, plaintext));
    }

    @Override
    public byte[] decrypt(byte[] message, byte[] associatedData) {
        if (message.length < NONCE_LENGTH + TAG_BITS / 8) {
            throw new CryptoException("message shorter than nonce + tag");
        }
        byte[] nonce = Arrays.copyOf(message, NONCE_LENGTH);
        return run(false, nonce, associatedData, Arrays.copyOfRange(message, NONCE_LENGTH, message.length));
    }

    private byte[] run(boolean encrypt, byte[] nonce, byte[] associatedData, byte[] input) {
        GCMModeCipher gcm = GCMBlockCipher.newInstance(newEngine());
        gcm.init(encrypt, new AEADParameters(new KeyParameter(key), TAG_BITS, nonce, associatedData));
        byte[] out = new byte[gcm.getOutputSize(input.length)];
        int length = gcm.processBytes(input, 0, input.length, out, 0);
        try {
            length += gcm.doFinal(out, length);
        } catch (InvalidCipherTextException e) {
            throw new CryptoException(algorithm() + " authentication failed", e);
        }
        return Arrays.copyOf(out, length);
    }

    /** One raw block through {@code engine} (no mode): the primitive itself, for known-answer tests. */
    protected static byte[] encryptBlock(BlockCipher engine, byte[] key, byte[] block) {
        if (block.length != engine.getBlockSize()) {
            throw new IllegalArgumentException("blocks are " + engine.getBlockSize() + " bytes, got " + block.length);
        }
        engine.init(true, new KeyParameter(key));
        byte[] out = new byte[block.length];
        engine.processBlock(block, 0, out, 0);
        return out;
    }
}
