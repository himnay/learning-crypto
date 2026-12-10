package com.org.learning.caas.server.api.crypto;

import java.util.List;

/**
 * Request and response bodies of the crypto API. Binary values are standard base64; tokens are JWE or JWS compact
 * strings. Records that carry plaintext, a message, hash input or a data key override {@code toString}, because
 * Spring logs bodies through it at DEBUG and TRACE.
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

    public record SignRequest(String keyAlias, String message) {

        @Override
        public String toString() {
            return "SignRequest[keyAlias=" + keyAlias + ", message=****]";
        }
    }

    public record SignatureResponse(String keyAlias, String signature) {
    }

    public record VerifyRequest(String message, String signature) {

        @Override
        public String toString() {
            return "VerifyRequest[message=****, signature=" + signature + "]";
        }
    }

    public record VerifyResponse(String keyAlias, boolean valid) {
    }

    public record DataKeyRequest(String keyAlias, Integer keyBits) {
    }

    public record DataKeyResponse(String keyAlias, String plaintextKey, String encryptedKey) {

        @Override
        public String toString() {
            return "DataKeyResponse[keyAlias=" + keyAlias + ", plaintextKey=****, encryptedKey=" + encryptedKey + "]";
        }
    }

    public record DataKeyDecryptRequest(String encryptedKey) {
    }

    public record DataKeyPlaintextResponse(String keyAlias, String plaintextKey) {

        @Override
        public String toString() {
            return "DataKeyPlaintextResponse[keyAlias=" + keyAlias + ", plaintextKey=****]";
        }
    }

    public record DataKeyRewrapRequest(String encryptedKey, String targetKeyAlias) {
    }

    public record EncryptedDataKeyResponse(String keyAlias, String encryptedKey) {
    }

    public record HashRequest(String algorithm, String data) {

        @Override
        public String toString() {
            return "HashRequest[algorithm=" + algorithm + ", data=****]";
        }
    }

    /** {@code digest} is lowercase hex; {@code algorithm} is the display name, such as {@code SHA-256}. */
    public record HashResponse(String algorithm, String digest) {
    }
}
