package com.org.learning.crypto.hash.keyed.hmac;

import com.org.learning.crypto.common.Bytes;
import com.org.learning.crypto.hash.nonkeyed.HashFunction;
import com.org.learning.crypto.hash.nonkeyed.sha2.Sha2;
import com.org.learning.crypto.hash.keyed.MacFunction;

import java.util.Arrays;

/**
 * HMAC exactly as RFC 2104 defines it, over any {@link HashFunction}:
 * <pre>
 *   K'   = H(K) if K is longer than the hash's block size, else K; then zero-padded to the block size
 *   HMAC = H((K' ⊕ opad) ‖ H((K' ⊕ ipad) ‖ message))        ipad = 0x36 repeated, opad = 0x5c repeated
 * </pre>
 * Why two nested hashes? The inner hash alone is {@code H(key ‖ message)}, which is length-extendable (see
 * {@link com.org.learning.crypto.hash.nonkeyed.sha2.LengthExtensionAttack}). The outer hash takes the inner digest as a
 * fixed-size input under a second derived key, so nobody can continue it. The two pads make the inner and outer
 * keys different without needing two keys.
 */
public final class HmacFromScratch implements MacFunction {

    private static final byte IPAD = 0x36;
    private static final byte OPAD = 0x5c;

    private final HashFunction hash;
    private final byte[] innerKeyPad;
    private final byte[] outerKeyPad;

    /**
     * @param hash      the underlying hash
     * @param blockSize its internal block size in bytes: 64 for MD5, SHA-1 and SHA-224/256; 128 for SHA-384/512
     * @param key       the secret key, any length
     */
    public HmacFromScratch(HashFunction hash, int blockSize, byte[] key) {
        this.hash = hash;
        byte[] shortKey = key.length > blockSize ? hash.hash(key) : key;
        byte[] blockKey = Arrays.copyOf(shortKey, blockSize); // zero-padded to one block
        innerKeyPad = new byte[blockSize];
        outerKeyPad = new byte[blockSize];
        for (int i = 0; i < blockSize; i++) {
            innerKeyPad[i] = (byte) (blockKey[i] ^ IPAD);
            outerKeyPad[i] = (byte) (blockKey[i] ^ OPAD);
        }
    }

    public static HmacFromScratch sha256(byte[] key) {
        return new HmacFromScratch(Sha2.SHA_256, 64, key);
    }

    public static HmacFromScratch sha512(byte[] key) {
        return new HmacFromScratch(Sha2.SHA_512, 128, key);
    }

    @Override
    public String algorithm() {
        return "HMAC-" + hash.algorithm() + " (from scratch)";
    }

    @Override
    public byte[] tag(byte[] message) {
        byte[] inner = hash.hash(Bytes.concat(innerKeyPad, message));
        return hash.hash(Bytes.concat(outerKeyPad, inner));
    }
}
