package com.org.learning.caas.server.api;

import java.util.Base64;

import com.org.learning.caas.server.error.CaasException;
import com.org.learning.caas.server.error.ErrorCode;

/**
 * Binary request fields travel as standard base64. Each is capped at 1 MiB decoded, and an oversized field is refused
 * from its length alone, before it is decoded. Surrounding whitespace is ignored.
 */
public final class Base64Fields {

    public static final int MAX_BYTES = 1_048_576;
    private static final int MAX_ENCODED_LENGTH = 4 * ((MAX_BYTES + 2) / 3);

    private Base64Fields() {
    }

    public static byte[] required(String field, String value) {
        if (value == null) {
            throw invalid(field + " is required");
        }
        return decode(field, value);
    }

    /** A missing field is an empty array. */
    public static byte[] optional(String field, String value) {
        return value == null ? new byte[0] : decode(field, value);
    }

    public static String encode(byte[] bytes) {
        return Base64.getEncoder().encodeToString(bytes);
    }

    private static byte[] decode(String field, String value) {
        String trimmed = value.strip();
        if (trimmed.length() > MAX_ENCODED_LENGTH) {
            throw invalid(field + " exceeds " + MAX_BYTES + " bytes");
        }
        byte[] bytes;
        try {
            bytes = Base64.getDecoder().decode(trimmed);
        } catch (IllegalArgumentException e) {
            throw invalid(field + " is not valid base64");
        }
        if (bytes.length > MAX_BYTES) {
            throw invalid(field + " exceeds " + MAX_BYTES + " bytes");
        }
        return bytes;
    }

    private static CaasException invalid(String detail) {
        return new CaasException(ErrorCode.INVALID_REQUEST, detail);
    }
}
