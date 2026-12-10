package com.org.learning.caas.server.domain;

import static java.nio.charset.StandardCharsets.US_ASCII;

import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * The protected header of a CaaS signature: exactly {@code {"alg","kid","typ"}}, in that order, with {@code alg}
 * HS256, HS384 or HS512 and {@code typ} {@code caas-sig}. Like {@link JweHeader}, each header has a single
 * canonical encoding.
 */
public record JwsHeader(String alg, String kid, String typ) {

    static final List<String> ALGORITHMS = List.of("HS256", "HS384", "HS512");
    static final String TYPE = "caas-sig";
    private static final Pattern JSON =
            Pattern.compile("\\{\"alg\":\"([^\"\\\\]*)\",\"kid\":\"([^\"\\\\]*)\",\"typ\":\"([^\"\\\\]*)\"}");

    public JwsHeader {
        if (!JweHeader.oneOf(alg, ALGORITHMS) || kid == null || !JweHeader.KID.matcher(kid).matches()
                || !TYPE.equals(typ)) {
            throw new IllegalArgumentException("unsupported JWS header: alg=" + alg + ", kid=" + kid + ", typ=" + typ);
        }
    }

    /** Base64url, without padding, of the canonical JSON. */
    public String encode() {
        return Base64Url.encode(("{\"alg\":\"" + alg + "\",\"kid\":\"" + kid + "\",\"typ\":\"" + typ + "\"}")
                .getBytes(US_ASCII));
    }

    /** Accepts only the canonical encoding that {@link #encode()} writes; anything else is {@code INVALID_REQUEST}. */
    public static JwsHeader decode(String segment) {
        if (segment == null || segment.length() > JweHeader.MAX_ENCODED_LENGTH) {
            throw Base64Url.invalid("the JWS header is not a CaaS header");
        }
        Matcher m = JSON.matcher(new String(Base64Url.decode(segment, "the JWS header"), US_ASCII));
        if (!m.matches()) {
            throw Base64Url.invalid("the JWS header must be exactly {\"alg\",\"kid\",\"typ\"}");
        }
        try {
            JwsHeader header = new JwsHeader(m.group(1), m.group(2), m.group(3));
            if (header.encode().equals(segment)) {
                return header;
            }
        } catch (IllegalArgumentException e) {
            // reported below without echoing the values
        }
        throw Base64Url.invalid("the JWS header has an unsupported alg, kid or typ");
    }
}
