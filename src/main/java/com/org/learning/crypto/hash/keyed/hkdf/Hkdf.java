package com.org.learning.crypto.hash.keyed.hkdf;

import com.org.learning.crypto.common.Bytes;
import com.org.learning.crypto.common.CryptoException;

import javax.crypto.KDF;
import javax.crypto.Mac;
import javax.crypto.spec.HKDFParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.io.ByteArrayOutputStream;
import java.security.GeneralSecurityException;
import java.util.Arrays;

/**
 * HKDF (RFC 5869) with HMAC-SHA256, built by hand: the standard way to turn a shared secret into keys. It is not a
 * MAC itself but a key derivation function made of one, in two steps:
 * <pre>
 *   extract:  PRK  = HMAC(salt, input key material)           concentrate the entropy into one uniform key
 *   expand:   T(1) = HMAC(PRK, info ‖ 0x01)
 *             T(i) = HMAC(PRK, T(i−1) ‖ info ‖ i)             output = T(1) ‖ T(2) ‖ … cut to the length asked
 * </pre>
 * The info string ties each output to its purpose ("client write key", "server write key"), so one secret yields
 * any number of independent keys. TLS 1.3's whole key schedule is HKDF, and so are the key derivations in Signal,
 * Noise and WireGuard, HPKE and MLS.
 *
 * <p>Since Java 25 the JDK has HKDF through the {@code javax.crypto.KDF} API (JEP 510). {@link #withJdk} shows the
 * call; the tests check both against the RFC vectors. Do not use HKDF on passwords: it is fast on purpose, so use a
 * password hash ({@code hash.password}) for those.
 */
public final class Hkdf {

    public static final int HASH_LENGTH = 32;
    private static final String HMAC = "HmacSHA256";

    private Hkdf() {
    }

    /** extract then expand. */
    public static byte[] derive(byte[] salt, byte[] inputKeyMaterial, byte[] info, int length) {
        return expand(extract(salt, inputKeyMaterial), info, length);
    }

    /** PRK = HMAC-SHA256(salt, IKM); an empty salt means 32 zero bytes, as the RFC says. */
    public static byte[] extract(byte[] salt, byte[] inputKeyMaterial) {
        return hmac(salt.length == 0 ? new byte[HASH_LENGTH] : salt, inputKeyMaterial);
    }

    /** Up to 255 × 32 = 8160 bytes of output keying material from a pseudorandom key. */
    public static byte[] expand(byte[] prk, byte[] info, int length) {
        if (length < 1 || length > 255 * HASH_LENGTH) {
            throw new IllegalArgumentException("HKDF-SHA256 output is 1..8160 bytes, got " + length);
        }
        ByteArrayOutputStream okm = new ByteArrayOutputStream(length + HASH_LENGTH);
        byte[] previous = new byte[0];
        for (int counter = 1; okm.size() < length; counter++) {
            previous = hmac(prk, Bytes.concat(previous, info, new byte[]{(byte) counter}));
            okm.writeBytes(previous);
        }
        return Arrays.copyOf(okm.toByteArray(), length);
    }

    /** The same derivation through the JDK's own HKDF, the {@code javax.crypto.KDF} API (final since Java 25). */
    public static byte[] withJdk(byte[] salt, byte[] inputKeyMaterial, byte[] info, int length) {
        try {
            HKDFParameterSpec.Builder extract = HKDFParameterSpec.ofExtract().addIKM(inputKeyMaterial);
            if (salt.length > 0) {
                extract.addSalt(salt); // no salt at all means the RFC's default of 32 zero bytes
            }
            return KDF.getInstance("HKDF-SHA256").deriveData(extract.thenExpand(info, length));
        } catch (GeneralSecurityException e) {
            throw new CryptoException("JDK HKDF failed", e);
        }
    }

    private static byte[] hmac(byte[] key, byte[] data) {
        try {
            Mac mac = Mac.getInstance(HMAC);
            mac.init(new SecretKeySpec(key, HMAC));
            return mac.doFinal(data);
        } catch (GeneralSecurityException e) {
            throw new CryptoException("every JDK must ship " + HMAC, e);
        }
    }
}
