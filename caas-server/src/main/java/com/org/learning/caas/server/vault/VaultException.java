package com.org.learning.caas.server.vault;

/** Vault could not be reached, or refused a request. The message says which request and why, never a secret. */
public class VaultException extends RuntimeException {

    public VaultException(String message, Throwable cause) {
        super(message, cause);
    }

    public VaultException(String message) {
        super(message);
    }
}
