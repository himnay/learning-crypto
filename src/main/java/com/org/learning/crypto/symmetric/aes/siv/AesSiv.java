package com.org.learning.crypto.symmetric.aes.siv;

import com.org.learning.crypto.common.Bytes;
import com.org.learning.crypto.common.CryptoException;
import com.org.learning.crypto.hash.keyed.cmac.AesCmac;
import com.org.learning.crypto.symmetric.AeadCipher;

import javax.crypto.Cipher;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.util.Arrays;

/**
 * AES-SIV (RFC 5297), built by hand from {@link AesCmac} and the JDK's AES-CTR: a <b>deterministic</b>
 * authenticated encryption. There is no nonce: the IV is synthesized from the inputs, and doubles as the tag.
 * <pre>
 *   V = S2V(K1, AD₁, …, ADₙ, P)          a CMAC-based PRF over every input
 *   C = AES-CTR(K2, V with bits 63 and 31 cleared, P)
 *   output = V ‖ C                         16 bytes longer than the plaintext
 *
 *   S2V: D = CMAC(0¹²⁸);  for each ADᵢ: D = dbl(D) ⊕ CMAC(ADᵢ)
 *        P ≥ 16 bytes: V = CMAC(P with D XORed into its last 16 bytes)
 *        P < 16 bytes: V = CMAC(dbl(D) ⊕ pad(P))
 * </pre>
 * Same key and inputs, same output. That suits key wrapping (its original purpose) and fields that must stay
 * searchable by equality, such as an encrypted column with a unique index (Google Tink calls this "deterministic
 * AEAD"). The only leak is that equal inputs give equal outputs. Put a random value in one associated-data
 * component and it becomes a nonce-based AEAD that survives nonce reuse; AES-GCM-SIV (RFC 8452) is the faster
 * design for that use. Decryption runs CTR first and then checks V, releasing nothing if it does not match.
 */
public final class AesSiv implements AeadCipher {

    public static final int TAG_LENGTH = 16;

    private final byte[] macKey;
    private final byte[] ctrKey;

    /** @param key 32, 48 or 64 bytes: the first half keys S2V, the second half keys CTR */
    public AesSiv(byte[] key) {
        if (key.length != 32 && key.length != 48 && key.length != 64) {
            throw new IllegalArgumentException("AES-SIV keys are 32, 48 or 64 bytes, got " + key.length);
        }
        macKey = Arrays.copyOf(key, key.length / 2);
        ctrKey = Arrays.copyOfRange(key, key.length / 2, key.length);
    }

    @Override
    public String algorithm() {
        return "AES-SIV";
    }

    /** V ‖ C for any number of associated-data components (RFC 5297 allows a vector of them). */
    public byte[] seal(byte[] plaintext, byte[]... associatedData) {
        byte[] v = s2v(associatedData, plaintext);
        return Bytes.concat(v, ctr(v, plaintext));
    }

    /** The plaintext, or {@link CryptoException} if anything was changed. */
    public byte[] open(byte[] sealed, byte[]... associatedData) {
        if (sealed.length < TAG_LENGTH) {
            throw new CryptoException("message shorter than the synthetic IV");
        }
        byte[] v = Arrays.copyOf(sealed, TAG_LENGTH);
        byte[] plaintext = ctr(v, Arrays.copyOfRange(sealed, TAG_LENGTH, sealed.length));
        if (!MessageDigest.isEqual(s2v(associatedData, plaintext), v)) {
            Arrays.fill(plaintext, (byte) 0);
            throw new CryptoException("AES-SIV authentication failed");
        }
        return plaintext;
    }

    /** One associated-data component; deterministic, so the same inputs always give the same output. */
    @Override
    public byte[] encrypt(byte[] plaintext, byte[] associatedData) {
        return seal(plaintext, associatedData);
    }

    @Override
    public byte[] decrypt(byte[] message, byte[] associatedData) {
        return open(message, associatedData);
    }

    private byte[] s2v(byte[][] associatedData, byte[] plaintext) {
        AesCmac cmac = new AesCmac(macKey);
        byte[] d = cmac.tag(new byte[16]);
        for (byte[] component : associatedData) {
            d = Bytes.xor(AesCmac.dbl(d), cmac.tag(component));
        }
        if (plaintext.length >= 16) {
            byte[] t = plaintext.clone();
            for (int i = 0; i < 16; i++) {
                t[t.length - 16 + i] ^= d[i]; // "xorend": XOR D into the last 16 bytes
            }
            return cmac.tag(t);
        }
        return cmac.tag(Bytes.xor(AesCmac.dbl(d), AesCmac.pad(plaintext)));
    }

    /** AES-CTR from V with bits 63 and 31 cleared, so counters kept as 32- or 64-bit integers agree everywhere. */
    private byte[] ctr(byte[] v, byte[] input) {
        byte[] counter = v.clone();
        counter[8] &= 0x7f;
        counter[12] &= 0x7f;
        try {
            Cipher cipher = Cipher.getInstance("AES/CTR/NoPadding");
            cipher.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(ctrKey, "AES"), new IvParameterSpec(counter));
            return cipher.doFinal(input);
        } catch (GeneralSecurityException e) {
            throw new CryptoException("AES-CTR failed", e);
        }
    }
}
