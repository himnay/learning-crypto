package com.org.learning.crypto.hash.keyed.gmac;

import com.org.learning.crypto.common.Bytes;
import com.org.learning.crypto.common.CryptoException;
import com.org.learning.crypto.hash.keyed.MacFunction;

import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.util.Arrays;

/**
 * GMAC (NIST SP 800-38D): AES-GCM with nothing to encrypt. The message goes in as associated data and only the tag
 * comes out, so it authenticates without encrypting. Fast where the CPU multiplies in GF(2¹²⁸) (PCLMULQDQ, ARM
 * PMULL); used in IPsec (AES-GMAC, RFC 4543) and MACsec (IEEE 802.1AE) for integrity-only links.
 *
 * <p>Unlike HMAC or CMAC it needs a <b>unique nonce for every message</b>. GHASH evaluates a polynomial at a secret
 * point H; two tags under the same key and nonce let an attacker solve for H and then forge at will (Joux's
 * "forbidden attack", 2006). So {@link #tag} returns {@code nonce ‖ tag} (12 + 16 bytes) with a fresh random
 * nonce, and {@link #verify} reads the nonce back.
 */
public final class AesGmac implements MacFunction {

    static final int NONCE_LENGTH = 12;
    static final int TAG_LENGTH = 16;

    private final SecretKeySpec key;

    /** @param key 16, 24 or 32 bytes */
    public AesGmac(byte[] key) {
        if (key.length != 16 && key.length != 24 && key.length != 32) {
            throw new IllegalArgumentException("AES keys are 16, 24 or 32 bytes, got " + key.length);
        }
        this.key = new SecretKeySpec(key, "AES");
    }

    @Override
    public String algorithm() {
        return "AES-GMAC";
    }

    /** {@code nonce ‖ tag}, with a fresh nonce: tagging the same message twice gives different output. */
    @Override
    public byte[] tag(byte[] message) {
        byte[] nonce = Bytes.random(NONCE_LENGTH);
        return Bytes.concat(nonce, tag(message, nonce));
    }

    @Override
    public boolean verify(byte[] message, byte[] nonceAndTag) {
        if (nonceAndTag.length != NONCE_LENGTH + TAG_LENGTH) {
            return false;
        }
        byte[] nonce = Arrays.copyOf(nonceAndTag, NONCE_LENGTH);
        return MessageDigest.isEqual(tag(message, nonce), Arrays.copyOfRange(nonceAndTag, NONCE_LENGTH,
                nonceAndTag.length));
    }

    /** The bare 16-byte tag under a caller-chosen nonce; package-private for known-answer tests. */
    byte[] tag(byte[] message, byte[] nonce) {
        try {
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.ENCRYPT_MODE, key, new GCMParameterSpec(TAG_LENGTH * 8, nonce));
            cipher.updateAAD(message);
            return cipher.doFinal(); // no plaintext: the output is just the tag
        } catch (GeneralSecurityException e) {
            throw new CryptoException("AES-GMAC failed", e);
        }
    }
}
