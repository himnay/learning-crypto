package com.org.learning.caas.server.security;

import java.util.Base64;

import com.org.learning.crypto.common.Bytes;
import com.org.learning.crypto.hash.nonkeyed.sha2.Sha2;

/**
 * Application API keys: {@code caas_} plus 32 random bytes in base64url. Only the SHA-256 of a key and its first 12
 * characters are stored. A plain hash is enough here, because the key is random, not a password.
 */
public final class ApiKeys {

    private static final String PREFIX = "caas_";
    private static final int PREFIX_LENGTH = 12;

    private ApiKeys() {
    }

    public static String generate() {
        return PREFIX + Base64.getUrlEncoder().withoutPadding().encodeToString(Bytes.random(32));
    }

    public static String hash(String apiKey) {
        return Sha2.SHA_256.hex(Bytes.utf8(apiKey));
    }

    /** The first 12 characters, shown so a key can be recognised without being revealed. */
    public static String prefix(String apiKey) {
        return apiKey.substring(0, Math.min(PREFIX_LENGTH, apiKey.length()));
    }
}
