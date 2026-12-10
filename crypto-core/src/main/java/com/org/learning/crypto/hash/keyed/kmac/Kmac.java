package com.org.learning.crypto.hash.keyed.kmac;

import com.org.learning.crypto.common.Bytes;
import com.org.learning.crypto.hash.keyed.MacFunction;
import org.bouncycastle.crypto.macs.KMAC;
import org.bouncycastle.crypto.params.KeyParameter;

/**
 * KMAC (NIST SP 800-185, 2016): the MAC built from SHA-3. A sponge is not length-extendable, so "hash the key, then
 * the message" is already a secure MAC with Keccak, and HMAC's double hashing is unnecessary. KMAC does exactly
 * that on cSHAKE, with careful framing:
 * <pre>
 *   KMAC128(K, X, L, S) = cSHAKE128(bytepad(encode_string(K), 168) ‖ X ‖ right_encode(L), L, "KMAC", S)
 * </pre>
 * <ul>
 *   <li>the key is length-prefixed and padded to a full 168-byte block, so it fills its own absorb step;</li>
 *   <li>the output length L is hashed in, so a 32-byte tag is not a prefix of a 64-byte tag;</li>
 *   <li>the customization string S separates uses: one key with S = "session" and S = "cookie" gives unrelated
 *       tags.</li>
 * </ul>
 * KMAC128 has 128-bit security, KMAC256 256-bit. Not in the JDK (as of Java 27), so this goes through Bouncy Castle.
 */
public final class Kmac implements MacFunction {

    public enum Variant {
        KMAC128(128),
        KMAC256(256);

        private final int securityBits;

        Variant(int securityBits) {
            this.securityBits = securityBits;
        }
    }

    private final Variant variant;
    private final byte[] key;
    private final byte[] customization;
    private final int tagLength;

    public Kmac(Variant variant, byte[] key, String customization, int tagLength) {
        if (key.length < variant.securityBits / 8) {
            throw new IllegalArgumentException(variant + " needs a key of at least " + variant.securityBits / 8
                    + " bytes, got " + key.length);
        }
        if (tagLength < 4) {
            throw new IllegalArgumentException("tags shorter than 4 bytes are too easy to guess, got " + tagLength);
        }
        this.variant = variant;
        this.key = key.clone();
        this.customization = Bytes.utf8(customization);
        this.tagLength = tagLength;
    }

    @Override
    public String algorithm() {
        return variant.name();
    }

    @Override
    public byte[] tag(byte[] message) {
        KMAC kmac = new KMAC(variant.securityBits, customization);
        kmac.init(new KeyParameter(key));
        kmac.update(message, 0, message.length);
        byte[] out = new byte[tagLength];
        kmac.doFinal(out, 0, tagLength); // this overload hashes in right_encode(8 · tagLength)
        return out;
    }
}
