package com.org.learning.caas.server.domain;

/**
 * A CaaS signature: a JWS in Compact Serialization with a detached payload (RFC 7515 Appendix F), written
 * {@code header..signature}. The caller keeps the message and supplies it again to verify.
 */
public record CaasJws(String protectedHeader, String signature) {

    /** A header and an HMAC-SHA512 tag fit in well under this. */
    public static final int MAX_LENGTH = 1024;

    public CaasJws {
        JwsHeader.decode(protectedHeader);
        if (Base64Url.decode(signature, "the signature").length == 0) {
            throw Base64Url.invalid("the signature is empty");
        }
    }

    public static CaasJws parse(String text) {
        if (text == null) {
            throw Base64Url.invalid("a JWS is required");
        }
        String trimmed = text.strip();
        if (trimmed.length() > MAX_LENGTH) {
            throw Base64Url.invalid("the JWS is longer than " + MAX_LENGTH + " characters");
        }
        String[] segments = trimmed.split("\\.", -1);
        if (segments.length != 3 || !segments[1].isEmpty()) {
            throw Base64Url.invalid("a CaaS signature is a JWS with a detached payload: header..signature");
        }
        return new CaasJws(segments[0], segments[2]);
    }

    public String compact() {
        return protectedHeader + ".." + signature;
    }

    public JwsHeader header() {
        return JwsHeader.decode(protectedHeader);
    }

    public byte[] signatureBytes() {
        return Base64Url.decode(signature, "the signature");
    }
}
