package com.org.learning.caas.server.api.crypto;

import java.util.List;

import io.swagger.v3.oas.annotations.media.Schema;

/**
 * Request and response bodies of the crypto API. Binary values are standard base64; tokens are JWE or JWS compact
 * strings. Records that carry plaintext, a message, hash input or a data key override {@code toString}, because
 * Spring logs bodies through it at DEBUG and TRACE.
 */
public final class CryptoDtos {

    private static final String ALIAS = "20261210151200345";
    private static final String BASE64 = "Standard base64, at most 1 MiB decoded";
    private static final String AAD = "Optional associated data in standard base64. The token does not carry it: "
            + "give the same value to decrypt";

    private CryptoDtos() {
    }

    public record EncryptRequest(@Schema(example = ALIAS) String keyAlias,
            @Schema(description = BASE64, example = "aGVsbG8=") String plaintext,
            @Schema(description = AAD, example = "Y3R4") String aad) {

        @Override
        public String toString() {
            return "EncryptRequest[keyAlias=" + keyAlias + ", plaintext=****, aad=" + aad + "]";
        }
    }

    public record DecryptRequest(@Schema(description = "A caas-ciphertext JWE") String ciphertext,
            @Schema(description = AAD, example = "Y3R4") String aad) {
    }

    public record ReencryptRequest(@Schema(description = "A caas-ciphertext JWE") String ciphertext,
            @Schema(description = AAD, example = "Y3R4") String aad,
            @Schema(description = "Defaults to the newest key of the source key's rotation chain", example = ALIAS)
            String targetKeyAlias) {
    }

    public record CiphertextResponse(String keyAlias,
            @Schema(description = "A caas-ciphertext JWE") String ciphertext) {
    }

    public record PlaintextResponse(String keyAlias, String plaintext) {

        @Override
        public String toString() {
            return "PlaintextResponse[keyAlias=" + keyAlias + ", plaintext=****]";
        }
    }

    public record DecodeRequest(@Schema(description = "A CaaS JWE in compact form") String token) {
    }

    /** The JWE's parts: the header as JSON, then {@code "hex:..."} for the other four. */
    public record DecodeResponse(List<Object> decoded) {
    }

    public record SignRequest(@Schema(example = ALIAS) String keyAlias,
            @Schema(description = BASE64, example = "aGVsbG8=") String message) {

        @Override
        public String toString() {
            return "SignRequest[keyAlias=" + keyAlias + ", message=****]";
        }
    }

    public record SignatureResponse(String keyAlias,
            @Schema(description = "A detached JWS: header..signature") String signature) {
    }

    public record VerifyRequest(@Schema(description = BASE64, example = "aGVsbG8=") String message,
            @Schema(description = "A detached JWS: header..signature") String signature) {

        @Override
        public String toString() {
            return "VerifyRequest[message=****, signature=" + signature + "]";
        }
    }

    public record ResignRequest(@Schema(description = BASE64, example = "aGVsbG8=") String message,
            @Schema(description = "The current signature, a detached JWS: header..signature") String signature,
            @Schema(description = "Defaults to the newest key of the signing key's rotation chain", example = ALIAS)
            String targetKeyAlias) {

        @Override
        public String toString() {
            return "ResignRequest[message=****, signature=" + signature + ", targetKeyAlias=" + targetKeyAlias + "]";
        }
    }

    public record VerifyResponse(String keyAlias, boolean valid) {
    }

    public record DataKeyRequest(@Schema(example = ALIAS) String keyAlias,
            @Schema(description = "128 or 256; defaults to 256", example = "256") Integer keyBits) {
    }

    public record DataKeyResponse(String keyAlias,
            @Schema(description = "Standard base64. Use it, then discard it; store only encryptedKey")
            String plaintextKey,
            @Schema(description = "A caas-dek JWE") String encryptedKey) {

        @Override
        public String toString() {
            return "DataKeyResponse[keyAlias=" + keyAlias + ", plaintextKey=****, encryptedKey=" + encryptedKey + "]";
        }
    }

    public record DataKeyDecryptRequest(@Schema(description = "A caas-dek JWE") String encryptedKey) {
    }

    public record DataKeyPlaintextResponse(String keyAlias, String plaintextKey) {

        @Override
        public String toString() {
            return "DataKeyPlaintextResponse[keyAlias=" + keyAlias + ", plaintextKey=****]";
        }
    }

    public record DataKeyRewrapRequest(@Schema(description = "A caas-dek JWE") String encryptedKey,
            @Schema(description = "Defaults to the newest key of the wrapping key's rotation chain", example = ALIAS)
            String targetKeyAlias) {
    }

    public record EncryptedDataKeyResponse(String keyAlias, String encryptedKey) {
    }

    public record HashRequest(
            @Schema(description = "SHA-256, SHA-384, SHA-512, SHA3-256, SHA3-512, BLAKE2b-512 or BLAKE3-256",
                    example = "SHA-256") String algorithm,
            @Schema(description = BASE64, example = "aGVsbG8=") String data) {

        @Override
        public String toString() {
            return "HashRequest[algorithm=" + algorithm + ", data=****]";
        }
    }

    /** {@code digest} is lowercase hex; {@code algorithm} is the display name, such as {@code SHA-256}. */
    public record HashResponse(String algorithm, String digest) {
    }
}
