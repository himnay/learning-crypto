package com.org.learning.caas.server.domain;

/**
 * A CaaS JWE in Compact Serialization (RFC 7516 §7.1): five base64url segments, kept as the strings they arrived
 * as. Every instance is well-formed: the constructor checks the header and the segment sizes, which needs no key.
 */
public record CaasJwe(String protectedHeader, String encryptedKey, String iv, String ciphertext, String tag) {

    /** Room for a 1 MiB plaintext; anything longer is refused before it is decoded. */
    public static final int MAX_LENGTH = 1_400_000;
    /** A 256-bit content-encryption key after AES Key Wrap. */
    static final int ENCRYPTED_KEY_BYTES = 40;
    static final int IV_BYTES = 12;
    static final int TAG_BYTES = 16;

    /**
     * Checks in the order of spec §5.4: every segment is strict base64url (step 3), then the segment sizes (step 4),
     * then the header exactly as CaaS writes it (step 5).
     */
    public CaasJwe {
        Base64Url.decode(protectedHeader, "the JWE header");
        byte[] wrappedKey = Base64Url.decode(encryptedKey, "the encrypted key");
        byte[] nonce = Base64Url.decode(iv, "the IV");
        Base64Url.decode(ciphertext, "the ciphertext");
        byte[] mac = Base64Url.decode(tag, "the tag");
        requireLength(wrappedKey, "the encrypted key", ENCRYPTED_KEY_BYTES);
        requireLength(nonce, "the IV", IV_BYTES);
        requireLength(mac, "the tag", TAG_BYTES);
        JweHeader.decode(protectedHeader);
    }

    public static CaasJwe parse(String text) {
        if (text == null) {
            throw Base64Url.invalid("a JWE is required");
        }
        String trimmed = text.strip();
        if (trimmed.length() > MAX_LENGTH) {
            throw Base64Url.invalid("the JWE is longer than " + MAX_LENGTH + " characters");
        }
        String[] segments = trimmed.split("\\.", -1);
        if (segments.length != 5) {
            throw Base64Url.invalid("a JWE has five segments separated by '.'");
        }
        return new CaasJwe(segments[0], segments[1], segments[2], segments[3], segments[4]);
    }

    public String compact() {
        return String.join(".", protectedHeader, encryptedKey, iv, ciphertext, tag);
    }

    public JweHeader header() {
        return JweHeader.decode(protectedHeader);
    }

    public byte[] encryptedKeyBytes() {
        return Base64Url.decode(encryptedKey, "the encrypted key");
    }

    public byte[] ivBytes() {
        return Base64Url.decode(iv, "the IV");
    }

    public byte[] ciphertextBytes() {
        return Base64Url.decode(ciphertext, "the ciphertext");
    }

    public byte[] tagBytes() {
        return Base64Url.decode(tag, "the tag");
    }

    private static void requireLength(byte[] bytes, String what, int length) {
        if (bytes.length != length) {
            throw Base64Url.invalid(what + " must be " + length + " bytes");
        }
    }
}
