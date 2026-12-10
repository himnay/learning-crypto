package com.org.learning.caas.console.client;

/** The CaaS server couldn't be reached at all: refused, timed out or unknown host. */
public class CaasServerUnavailableException extends RuntimeException {

    private static final long serialVersionUID = 1L;

    public CaasServerUnavailableException(String message, Throwable cause) {
        super(message, cause);
    }
}
