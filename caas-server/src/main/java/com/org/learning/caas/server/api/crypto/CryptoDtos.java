package com.org.learning.caas.server.api.crypto;

import java.util.List;

/**
 * Request and response bodies of the crypto API. Binary values are standard base64; tokens are JWE or JWS compact
 * strings. Records that carry plaintext override {@code toString}, because Spring logs bodies through it at DEBUG.
 */
public final class CryptoDtos {

    private CryptoDtos() {
    }

    public record EncryptRequest(String keyAlias, String plaintext, String aad) {

        @Override
        public String toString() {
            return "EncryptRequest[keyAlias=" + keyAlias + ", plaintext=****, aad=" + aad + "]";
        }
    }

    public record DecryptRequest(String ciphertext, String aad) {
    }

    public record ReencryptRequest(String ciphertext, String aad, String targetKeyAlias) {
    }

    public record CiphertextResponse(String keyAlias, String ciphertext) {
    }

    public record PlaintextResponse(String keyAlias, String plaintext) {

        @Override
        public String toString() {
            return "PlaintextResponse[keyAlias=" + keyAlias + ", plaintext=****]";
        }
    }

    public record DecodeRequest(String token) {
    }

    /** The JWE's parts: the header as JSON, then {@code "hex:..."} for the other four. */
    public record DecodeResponse(List<Object> decoded) {
    }
}
