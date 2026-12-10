package com.org.learning.caas.server.domain;

import java.util.Arrays;
import java.util.stream.Collectors;

import com.org.learning.caas.server.error.CaasException;
import com.org.learning.caas.server.error.ErrorCode;
import com.org.learning.crypto.hash.keyed.MacFunction;
import com.org.learning.crypto.hash.keyed.hmac.Hmac;

/**
 * The kinds of key CaaS creates. An encryption key is a key-encryption key: for every token it wraps a fresh
 * AES-256-GCM content key with AES Key Wrap (the JWE {@code alg} A128KW or A256KW), and it is never used directly
 * with AES-GCM. The codes say so, to keep that key separation from being forgotten later.
 */
public enum KeyProfile {
    JWE_A128KW("JWE-A128KW", "AES 128", KeyUsage.ENCRYPT_DECRYPT, 16, "A128KW"),
    JWE_A256KW("JWE-A256KW", "AES 256", KeyUsage.ENCRYPT_DECRYPT, 32, "A256KW"),
    HMAC_SHA256("HMAC-SHA256", "HMAC 256", KeyUsage.SIGN_VERIFY, 32, "HS256"),
    HMAC_SHA384("HMAC-SHA384", "HMAC 384", KeyUsage.SIGN_VERIFY, 48, "HS384"),
    HMAC_SHA512("HMAC-SHA512", "HMAC 512", KeyUsage.SIGN_VERIFY, 64, "HS512"),
    AES256_KW("AES256-KW", "AES 256", KeyUsage.WRAP_UNWRAP, 32, "A256KW");

    private static final String CODES =
            Arrays.stream(values()).map(KeyProfile::code).collect(Collectors.joining(", "));

    private final String code;
    private final String format;
    private final KeyUsage usage;
    private final int materialLength;
    private final String joseAlg;

    KeyProfile(String code, String format, KeyUsage usage, int materialLength, String joseAlg) {
        this.code = code;
        this.format = format;
        this.usage = usage;
        this.materialLength = materialLength;
        this.joseAlg = joseAlg;
    }

    public String code() {
        return code;
    }

    /** The format the console shows, such as {@code "AES 256"}. */
    public String format() {
        return format;
    }

    public KeyUsage usage() {
        return usage;
    }

    /** The size of the key material in bytes. */
    public int materialLength() {
        return materialLength;
    }

    /** The JOSE {@code alg} of the tokens made with a key of this profile. */
    public String joseAlg() {
        return joseAlg;
    }

    public static KeyProfile fromCode(String code) {
        for (KeyProfile profile : values()) {
            if (profile.code.equals(code)) {
                return profile;
            }
        }
        throw new CaasException(ErrorCode.INVALID_REQUEST, "unknown key profile; use one of " + CODES);
    }

    /** The HMAC for a Sign/Verify key. */
    public MacFunction mac(byte[] material) {
        Hmac.Algorithm algorithm = switch (this) {
            case HMAC_SHA256 -> Hmac.Algorithm.HMAC_SHA256;
            case HMAC_SHA384 -> Hmac.Algorithm.HMAC_SHA384;
            case HMAC_SHA512 -> Hmac.Algorithm.HMAC_SHA512;
            default -> throw new IllegalStateException(code + " is not a Sign/Verify profile");
        };
        return new Hmac(algorithm, material);
    }
}
