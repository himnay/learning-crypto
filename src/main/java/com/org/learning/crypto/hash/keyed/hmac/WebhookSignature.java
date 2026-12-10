package com.org.learning.crypto.hash.keyed.hmac;

import com.org.learning.crypto.common.Bytes;

import java.security.MessageDigest;

/**
 * HMAC in the wild: checking a webhook the way GitHub signs deliveries. The sender puts
 * {@code X-Hub-Signature-256: sha256=<hex>} on the request, where hex is HMAC-SHA256(webhook secret, raw body).
 *
 * <p>The rules that matter:
 * <ul>
 *   <li>Hash the <i>raw</i> request bytes. Parsed and re-serialised JSON differs (key order, whitespace).</li>
 *   <li>Compare in constant time ({@link MessageDigest#isEqual}).</li>
 *   <li>This scheme has no timestamp, so a captured delivery can be replayed. Schemes that sign
 *       {@code timestamp + "." + body} and reject old timestamps (Stripe, Slack) close that gap.</li>
 * </ul>
 */
public final class WebhookSignature {

    public static final String HEADER = "X-Hub-Signature-256";
    private static final String PREFIX = "sha256=";

    private WebhookSignature() {
    }

    /** The header value a sender attaches to {@code rawBody}. */
    public static String sign(byte[] secret, byte[] rawBody) {
        return PREFIX + Bytes.hex(new Hmac(Hmac.Algorithm.HMAC_SHA256, secret).tag(rawBody));
    }

    /** True only if {@code headerValue} is a well-formed signature of exactly these bytes under {@code secret}. */
    public static boolean verify(byte[] secret, byte[] rawBody, String headerValue) {
        if (headerValue == null || !headerValue.startsWith(PREFIX)) {
            return false;
        }
        byte[] received;
        try {
            received = Bytes.fromHex(headerValue.substring(PREFIX.length()));
        } catch (IllegalArgumentException notHex) {
            return false;
        }
        byte[] expected = new Hmac(Hmac.Algorithm.HMAC_SHA256, secret).tag(rawBody);
        return MessageDigest.isEqual(expected, received);
    }
}
