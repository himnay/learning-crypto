package com.org.learning.caas.server.error;

/** The machine-readable error codes of the API, each with the HTTP status it maps to. */
public enum ErrorCode {
    UNAUTHORIZED(401),
    APPLICATION_NOT_FOUND(404),
    KEY_NOT_FOUND(404),
    WRONG_KEY_USAGE(400),
    KEY_ROTATED(409),
    KEY_EXPIRED(409),
    KEY_DISABLED(409),
    DECRYPTION_FAILED(422),
    SIGNATURE_INVALID(422),
    INVALID_REQUEST(400),
    CONFLICT(409);

    private final int httpStatus;

    ErrorCode(int httpStatus) {
        this.httpStatus = httpStatus;
    }

    public int httpStatus() {
        return httpStatus;
    }
}
