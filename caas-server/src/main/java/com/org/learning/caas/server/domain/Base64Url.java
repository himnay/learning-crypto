package com.org.learning.caas.server.domain;

import java.util.Base64;
import java.util.regex.Pattern;

import com.org.learning.caas.server.error.CaasException;
import com.org.learning.caas.server.error.ErrorCode;

/** Base64url without padding (RFC 7515 §2), decoded strictly, so that every byte string has exactly one text. */
final class Base64Url {

    private static final Base64.Encoder ENCODER = Base64.getUrlEncoder().withoutPadding();
    private static final Base64.Decoder DECODER = Base64.getUrlDecoder();
    private static final Pattern ALPHABET = Pattern.compile("[A-Za-z0-9_-]*");

    private Base64Url() {
    }

    static String encode(byte[] bytes) {
        return ENCODER.encodeToString(bytes);
    }

    /**
     * Accepts only the url-safe alphabet, without padding, in canonical form: the unused low bits of the last
     * character must be zero, so re-encoding gives back the same text. Anything else is {@code INVALID_REQUEST}.
     */
    static byte[] decode(String text, String what) {
        if (text == null || !ALPHABET.matcher(text).matches()) {
            throw invalid(what + " is not unpadded base64url");
        }
        byte[] bytes;
        try {
            bytes = DECODER.decode(text);
        } catch (IllegalArgumentException e) {
            throw invalid(what + " is not unpadded base64url");
        }
        if (!encode(bytes).equals(text)) {
            throw invalid(what + " is not canonical base64url");
        }
        return bytes;
    }

    static CaasException invalid(String detail) {
        return new CaasException(ErrorCode.INVALID_REQUEST, detail);
    }
}
