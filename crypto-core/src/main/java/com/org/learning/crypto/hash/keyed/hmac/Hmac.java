package com.org.learning.crypto.hash.keyed.hmac;

import com.org.learning.crypto.common.Bytes;
import com.org.learning.crypto.common.CryptoException;
import com.org.learning.crypto.hash.keyed.MacFunction;

import javax.crypto.Mac;
import javax.crypto.SecretKey;
import javax.crypto.spec.SecretKeySpec;
import java.security.GeneralSecurityException;

/**
 * HMAC (RFC 2104) through the JDK's {@link Mac}: the standard keyed hash. Used for JWT HS256, AWS SigV4 request
 * signing, webhook signatures ({@link WebhookSignature}), TOTP codes and the TLS 1.2 PRF; TLS 1.3 uses it inside
 * HKDF. {@link HmacFromScratch} shows what happens inside.
 */
public final class Hmac implements MacFunction {

    public enum Algorithm {
        /** Still secure as HMAC (it needs PRF security, not collision resistance); the TOTP default. */
        HMAC_SHA1("HmacSHA1", 20),
        HMAC_SHA256("HmacSHA256", 32),
        HMAC_SHA384("HmacSHA384", 48),
        HMAC_SHA512("HmacSHA512", 64);

        private final String jcaName;
        private final int tagLength;

        Algorithm(String jcaName, int tagLength) {
            this.jcaName = jcaName;
            this.tagLength = tagLength;
        }

        public String jcaName() {
            return jcaName;
        }

        public int tagLength() {
            return tagLength;
        }
    }

    private final Algorithm algorithm;
    private final SecretKey key;

    public Hmac(Algorithm algorithm, byte[] key) {
        this.algorithm = algorithm;
        this.key = new SecretKeySpec(key, algorithm.jcaName); // SecretKeySpec keeps its own copy of the bytes
    }

    /**
     * A random key as long as the hash output, as RFC 2104 recommends: shorter keys weaken HMAC, longer ones add
     * nothing (keys longer than the block size are hashed down first).
     */
    public static byte[] newKey(Algorithm algorithm) {
        return Bytes.random(algorithm.tagLength);
    }

    @Override
    public String algorithm() {
        return algorithm.jcaName;
    }

    @Override
    public byte[] tag(byte[] message) {
        try {
            Mac mac = Mac.getInstance(algorithm.jcaName); // a Mac is stateful and not thread-safe: one per call
            mac.init(key);
            return mac.doFinal(message);
        } catch (GeneralSecurityException e) {
            throw new CryptoException(algorithm.jcaName + " failed", e);
        }
    }
}
