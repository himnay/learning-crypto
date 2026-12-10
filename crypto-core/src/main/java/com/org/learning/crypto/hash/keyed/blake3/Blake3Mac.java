package com.org.learning.crypto.hash.keyed.blake3;

import com.org.learning.crypto.hash.keyed.MacFunction;
import com.org.learning.crypto.hash.nonkeyed.blake3.Blake3;
import org.bouncycastle.crypto.params.Blake3Parameters;

/**
 * BLAKE3's keyed-hash mode: the 32-byte key replaces the IV, so every compression is keyed. It is a MAC (and a
 * PRF) with no HMAC wrapper; like the plain hash, the tag can be any length.
 *
 * <p>The plain hash and the derive-key mode are in {@link Blake3}.
 */
public final class Blake3Mac implements MacFunction {

    public static final int KEY_LENGTH = 32;

    private final byte[] key;
    private final int tagLength;

    /** A 32-byte tag. */
    public Blake3Mac(byte[] key) {
        this(key, 32);
    }

    public Blake3Mac(byte[] key, int tagLength) {
        if (key.length != KEY_LENGTH) {
            throw new IllegalArgumentException("BLAKE3 keys are exactly 32 bytes, got " + key.length);
        }
        if (tagLength < 1) {
            throw new IllegalArgumentException("tag length must be positive, got " + tagLength);
        }
        this.key = key.clone();
        this.tagLength = tagLength;
    }

    @Override
    public String algorithm() {
        return "BLAKE3-keyed";
    }

    @Override
    public byte[] tag(byte[] message) {
        return Blake3.run(Blake3Parameters.key(key.clone()), message, tagLength);
    }
}
