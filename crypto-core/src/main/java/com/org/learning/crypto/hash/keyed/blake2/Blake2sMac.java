package com.org.learning.crypto.hash.keyed.blake2;

import com.org.learning.crypto.hash.keyed.MacFunction;
import org.bouncycastle.crypto.digests.Blake2sDigest;

/**
 * Keyed BLAKE2s: the 32-bit sibling of {@link Blake2bMac}. Keys and tags are 1 to 32 bytes. WireGuard uses
 * keyed BLAKE2s for its handshake MACs.
 */
public final class Blake2sMac implements MacFunction {

    public static final int MAX_KEY_LENGTH = 32;
    public static final int MAX_TAG_LENGTH = 32;

    private final byte[] key;
    private final int tagLength;

    /** A 32-byte tag. */
    public Blake2sMac(byte[] key) {
        this(key, MAX_TAG_LENGTH);
    }

    public Blake2sMac(byte[] key, int tagLength) {
        if (key.length < 1 || key.length > MAX_KEY_LENGTH) {
            throw new IllegalArgumentException("BLAKE2s keys are 1..32 bytes, got " + key.length);
        }
        if (tagLength < 1 || tagLength > MAX_TAG_LENGTH) {
            throw new IllegalArgumentException("BLAKE2s tags are 1..32 bytes, got " + tagLength);
        }
        this.key = key.clone();
        this.tagLength = tagLength;
    }

    @Override
    public String algorithm() {
        return "BLAKE2s-" + tagLength * 8 + "-MAC";
    }

    @Override
    public byte[] tag(byte[] message) {
        Blake2sDigest digest = new Blake2sDigest(key, tagLength, null, null);
        digest.update(message, 0, message.length);
        byte[] out = new byte[tagLength];
        digest.doFinal(out, 0);
        return out;
    }
}
