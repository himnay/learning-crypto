package com.org.learning.crypto.hash.keyed.blake2;

import com.org.learning.crypto.hash.keyed.MacFunction;
import org.bouncycastle.crypto.digests.Blake2bDigest;

/**
 * Keyed BLAKE2b (RFC 7693 §2.5): the key goes into BLAKE2b's own parameter block and is processed as the first
 * block, so one pass gives a MAC. No HMAC wrapper is needed, because BLAKE2 is not length-extendable.
 * Keys are 1 to 64 bytes (use 32 random bytes or more); tags are 1 to 64 bytes.
 *
 * <p>The non-keyed hash is {@link com.org.learning.crypto.hash.nonkeyed.blake2.Blake2b}.
 */
public final class Blake2bMac implements MacFunction {

    public static final int MAX_KEY_LENGTH = 64;
    public static final int MAX_TAG_LENGTH = 64;

    private final byte[] key;
    private final int tagLength;

    /** A 64-byte tag. */
    public Blake2bMac(byte[] key) {
        this(key, MAX_TAG_LENGTH);
    }

    public Blake2bMac(byte[] key, int tagLength) {
        if (key.length < 1 || key.length > MAX_KEY_LENGTH) {
            throw new IllegalArgumentException("BLAKE2b keys are 1..64 bytes, got " + key.length);
        }
        if (tagLength < 1 || tagLength > MAX_TAG_LENGTH) {
            throw new IllegalArgumentException("BLAKE2b tags are 1..64 bytes, got " + tagLength);
        }
        this.key = key.clone();
        this.tagLength = tagLength;
    }

    @Override
    public String algorithm() {
        return "BLAKE2b-" + tagLength * 8 + "-MAC";
    }

    @Override
    public byte[] tag(byte[] message) {
        Blake2bDigest digest = new Blake2bDigest(key, tagLength, null, null);
        digest.update(message, 0, message.length);
        byte[] out = new byte[tagLength];
        digest.doFinal(out, 0);
        return out;
    }
}
