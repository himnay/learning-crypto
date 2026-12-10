package com.org.learning.crypto.symmetric.salsa20;

import com.org.learning.crypto.common.Bytes;
import com.org.learning.crypto.common.CryptoException;
import com.org.learning.crypto.symmetric.SymmetricCipher;
import org.bouncycastle.crypto.engines.XSalsa20Engine;
import org.bouncycastle.crypto.macs.Poly1305;
import org.bouncycastle.crypto.params.KeyParameter;
import org.bouncycastle.crypto.params.ParametersWithIV;

import java.security.MessageDigest;
import java.util.Arrays;

/**
 * XSalsa20-Poly1305: NaCl's and libsodium's {@code crypto_secretbox}, through Bouncy Castle's XSalsa20 and
 * Poly1305. Salsa20 (Bernstein, 2005) is ChaCha20's predecessor: the same add-rotate-XOR idea with a slightly
 * different quarter round, and one of the eSTREAM portfolio stream ciphers. XSalsa20 stretches the nonce to 24
 * bytes through HSalsa20 (as XChaCha20 does through HChaCha20), so nonces can simply be random.
 * <pre>
 *   keystream  = XSalsa20(key, nonce)
 *   poly key   = keystream[0..32)                  a fresh one-time Poly1305 key per message
 *   ciphertext = plaintext ⊕ keystream[32..)
 *   tag        = Poly1305(poly key, ciphertext)    encrypt-then-MAC
 *   message    = nonce ‖ tag ‖ ciphertext          libsodium's "easy" layout: the tag comes first
 * </pre>
 * There is no associated data, so it is not an AEAD in this repository's sense, but every byte is authenticated.
 * It is what libsodium-based apps and NaCl's {@code box} (after the key exchange) encrypt with; new designs tend
 * to choose XChaCha20-Poly1305, which adds associated data.
 */
public final class XSalsa20Poly1305 implements SymmetricCipher {

    public static final int KEY_LENGTH = 32;
    static final int NONCE_LENGTH = 24;
    static final int TAG_LENGTH = 16;

    private final byte[] key;

    public XSalsa20Poly1305(byte[] key) {
        if (key.length != KEY_LENGTH) {
            throw new IllegalArgumentException("XSalsa20-Poly1305 keys are 32 bytes, got " + key.length);
        }
        this.key = key.clone();
    }

    @Override
    public String algorithm() {
        return "XSalsa20-Poly1305";
    }

    @Override
    public byte[] encrypt(byte[] plaintext) {
        byte[] nonce = Bytes.random(NONCE_LENGTH);
        return Bytes.concat(nonce, seal(plaintext, nonce));
    }

    @Override
    public byte[] decrypt(byte[] message) {
        if (message.length < NONCE_LENGTH + TAG_LENGTH) {
            throw new CryptoException("message shorter than nonce + tag");
        }
        byte[] nonce = Arrays.copyOf(message, NONCE_LENGTH);
        byte[] tag = Arrays.copyOfRange(message, NONCE_LENGTH, NONCE_LENGTH + TAG_LENGTH);
        byte[] ciphertext = Arrays.copyOfRange(message, NONCE_LENGTH + TAG_LENGTH, message.length);

        XSalsa20Engine salsa = keystream(nonce);
        byte[] polyKey = squeeze(salsa, new byte[32]);
        if (!MessageDigest.isEqual(poly1305(polyKey, ciphertext), tag)) {
            throw new CryptoException("XSalsa20-Poly1305 authentication failed"); // checked before decrypting
        }
        return squeeze(salsa, ciphertext);
    }

    /** {@code tag ‖ ciphertext} under a caller-chosen nonce, byte for byte libsodium's crypto_secretbox_easy. */
    byte[] seal(byte[] plaintext, byte[] nonce) {
        XSalsa20Engine salsa = keystream(nonce);
        byte[] polyKey = squeeze(salsa, new byte[32]);
        byte[] ciphertext = squeeze(salsa, plaintext);
        return Bytes.concat(poly1305(polyKey, ciphertext), ciphertext);
    }

    private XSalsa20Engine keystream(byte[] nonce) {
        XSalsa20Engine salsa = new XSalsa20Engine();
        salsa.init(true, new ParametersWithIV(new KeyParameter(key), nonce));
        return salsa;
    }

    /** XORs the next keystream bytes into {@code input}; zeros in give raw keystream out. */
    private static byte[] squeeze(XSalsa20Engine salsa, byte[] input) {
        byte[] out = new byte[input.length];
        salsa.processBytes(input, 0, input.length, out, 0);
        return out;
    }

    private static byte[] poly1305(byte[] oneTimeKey, byte[] data) {
        Poly1305 poly = new Poly1305();
        poly.init(new KeyParameter(oneTimeKey));
        poly.update(data, 0, data.length);
        byte[] tag = new byte[TAG_LENGTH];
        poly.doFinal(tag, 0);
        return tag;
    }
}
