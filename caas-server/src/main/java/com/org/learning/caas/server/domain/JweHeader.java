package com.org.learning.caas.server.domain;

import static java.nio.charset.StandardCharsets.US_ASCII;

import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * The protected header of a CaaS JWE: exactly {@code {"alg","enc","kid","typ"}}, in that order, and nothing else.
 * Every value comes from a fixed set or is digits, so the JSON never needs escaping and each header has a single
 * canonical encoding. Members a general JOSE library would act on ({@code zip}, {@code crit}, {@code jku},
 * {@code jwk} and the rest) can never appear.
 */
public record JweHeader(String alg, String enc, String kid, String typ) {

    static final List<String> ALGORITHMS = List.of("A128KW", "A256KW");
    public static final String ENCRYPTION = "A256GCM";
    static final List<String> TYPES = List.of("caas-ciphertext", "caas-dek");
    static final Pattern KID = Pattern.compile("[0-9]{17}");
    static final int MAX_ENCODED_LENGTH = 256;
    private static final Pattern JSON = Pattern.compile(
            "\\{\"alg\":\"([^\"\\\\]*)\",\"enc\":\"([^\"\\\\]*)\",\"kid\":\"([^\"\\\\]*)\",\"typ\":\"([^\"\\\\]*)\"}");

    public JweHeader {
        if (!oneOf(alg, ALGORITHMS) || !ENCRYPTION.equals(enc) || kid == null || !KID.matcher(kid).matches()
                || !oneOf(typ, TYPES)) {
            throw new IllegalArgumentException("unsupported JWE header: alg=" + alg + ", enc=" + enc + ", kid=" + kid
                    + ", typ=" + typ);
        }
    }

    /** Base64url, without padding, of the canonical JSON. */
    public String encode() {
        String json = "{\"alg\":\"" + alg + "\",\"enc\":\"" + enc + "\",\"kid\":\"" + kid + "\",\"typ\":\"" + typ
                + "\"}";
        return Base64Url.encode(json.getBytes(US_ASCII));
    }

    /** Accepts only the canonical encoding that {@link #encode()} writes; anything else is {@code INVALID_REQUEST}. */
    public static JweHeader decode(String segment) {
        if (segment == null || segment.length() > MAX_ENCODED_LENGTH) {
            throw Base64Url.invalid("the JWE header is not a CaaS header");
        }
        Matcher m = JSON.matcher(new String(Base64Url.decode(segment, "the JWE header"), US_ASCII));
        if (!m.matches()) {
            throw Base64Url.invalid("the JWE header must be exactly {\"alg\",\"enc\",\"kid\",\"typ\"}");
        }
        try {
            JweHeader header = new JweHeader(m.group(1), m.group(2), m.group(3), m.group(4));
            if (header.encode().equals(segment)) {
                return header;
            }
        } catch (IllegalArgumentException e) {
            // reported below without echoing the values
        }
        throw Base64Url.invalid("the JWE header has an unsupported alg, enc, kid or typ");
    }

    static boolean oneOf(String value, List<String> allowed) {
        return value != null && allowed.contains(value);
    }
}
