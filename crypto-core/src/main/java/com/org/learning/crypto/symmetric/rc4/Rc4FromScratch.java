package com.org.learning.crypto.symmetric.rc4;

/**
 * RC4 (Rivest, 1987; leaked 1994), written out. The whole cipher is a 256-byte permutation and two indices:
 * <pre>
 *   KSA  (key scheduling):  S = 0..255; for i: j += S[i] + key[i mod len]; swap(S[i], S[j])
 *   PRGA (keystream):       i++; j += S[i]; swap(S[i], S[j]); output S[S[i] + S[j]]
 * </pre>
 * It takes no nonce, so the same key always gives the same keystream. WEP glued a per-packet IV in front of the
 * key, and the weak key schedule then leaked the key (Fluhrer, Mantin and Shamir, 2001).
 */
public final class Rc4FromScratch {

    private Rc4FromScratch() {
    }

    /** The first {@code length} keystream bytes for {@code key}. */
    public static byte[] keystream(byte[] key, int length) {
        if (key.length < 1 || key.length > 256) {
            throw new IllegalArgumentException("RC4 keys are 1..256 bytes, got " + key.length);
        }
        int[] s = new int[256];
        for (int i = 0; i < 256; i++) {
            s[i] = i;
        }
        for (int i = 0, j = 0; i < 256; i++) { // KSA
            j = (j + s[i] + (key[i % key.length] & 0xff)) & 0xff;
            swap(s, i, j);
        }
        byte[] out = new byte[length];
        for (int n = 0, i = 0, j = 0; n < length; n++) { // PRGA
            i = (i + 1) & 0xff;
            j = (j + s[i]) & 0xff;
            swap(s, i, j);
            out[n] = (byte) s[(s[i] + s[j]) & 0xff];
        }
        return out;
    }

    /** Encrypts or decrypts (the same operation): XOR with the keystream. */
    public static byte[] apply(byte[] key, byte[] input) {
        byte[] keystream = keystream(key, input.length);
        byte[] out = new byte[input.length];
        for (int i = 0; i < input.length; i++) {
            out[i] = (byte) (input[i] ^ keystream[i]);
        }
        return out;
    }

    private static void swap(int[] s, int i, int j) {
        int t = s[i];
        s[i] = s[j];
        s[j] = t;
    }
}
