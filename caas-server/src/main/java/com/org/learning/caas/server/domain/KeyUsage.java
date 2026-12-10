package com.org.learning.caas.server.domain;

import java.util.List;

/** What a key may be used for. Each usage has its own operations and its own JOSE {@code typ}. */
public enum KeyUsage {
    ENCRYPT_DECRYPT("Encrypt, Decrypt", List.of("ENCRYPT", "DECRYPT"), "caas-ciphertext"),
    SIGN_VERIFY("Sign, Verify", List.of("SIGN", "VERIFY"), "caas-sig"),
    WRAP_UNWRAP("Wrap key, Unwrap key", List.of("WRAP_KEY", "UNWRAP_KEY"), "caas-dek");

    private final String label;
    private final List<String> operations;
    private final String tokenType;

    KeyUsage(String label, List<String> operations, String tokenType) {
        this.label = label;
        this.operations = operations;
        this.tokenType = tokenType;
    }

    /** The label the console shows, such as {@code "Encrypt, Decrypt"}. */
    public String label() {
        return label;
    }

    public List<String> operations() {
        return operations;
    }

    /** The JOSE {@code typ} of the tokens made with a key of this usage; endpoints accept only their own. */
    public String tokenType() {
        return tokenType;
    }
}
