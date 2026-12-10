package com.org.learning.caas.console.client;

/**
 * The CaaS server answered with an error. {@code code} and {@code detail} come from its problem details; when the
 * answer wasn't a problem (a proxy's error page, say), {@code code} is null.
 */
public class CaasServerException extends RuntimeException {

    private static final long serialVersionUID = 1L;

    private final int status;
    private final String code;
    private final String detail;

    public CaasServerException(int status, String code, String detail) {
        super("the CaaS server answered " + status + (code == null ? "" : " " + code)
                + (detail == null ? "" : ": " + detail));
        this.status = status;
        this.code = code;
        this.detail = detail;
    }

    public int status() {
        return status;
    }

    public String code() {
        return code;
    }

    public String detail() {
        return detail;
    }
}
