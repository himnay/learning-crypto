package com.org.learning.crypto.common;

import java.io.Serial;

/**
 * Unchecked wrapper for the JCA's checked {@link java.security.GeneralSecurityException}, so call sites stay
 * readable. The original exception is kept as the cause: an AEAD tag failure, for example, arrives here with an
 * {@link javax.crypto.AEADBadTagException} cause.
 */
public class CryptoException extends RuntimeException {

    @Serial
    private static final long serialVersionUID = 1L;

    public CryptoException(String message) {
        super(message);
    }

    public CryptoException(String message, Throwable cause) {
        super(message, cause);
    }
}
