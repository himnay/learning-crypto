package com.org.learning.caas.server.security;

import java.security.MessageDigest;
import java.util.Map;

import com.org.learning.crypto.common.Bytes;

/**
 * The admin API key. The server reads it from Vault's key-value store when it starts, so a change in Vault takes a
 * restart, and the console's {@code CAAS_ADMIN_API_KEY} has to change with it. It is never logged.
 */
public final class AdminApiKey {

    /** The field of the Vault entry that holds the key. */
    public static final String FIELD = "admin-api-key";

    private final byte[] key;

    private AdminApiKey(String key) {
        this.key = Bytes.utf8(key);
    }

    /** From the fields of a Vault key-value entry; {@code path} names the entry in the error when the key is missing. */
    public static AdminApiKey from(Map<String, String> entry, String path) {
        String key = entry == null ? null : entry.get(FIELD);
        if (key == null || key.isBlank()) {
            throw new IllegalStateException("the Vault entry " + path + " has no " + FIELD
                    + " (vault/init.sh puts the dev one there)");
        }
        return new AdminApiKey(key);
    }

    /** Compared in constant time, so how long a refusal takes doesn't tell how much of a guess was right. */
    public boolean matches(String presented) {
        return MessageDigest.isEqual(Bytes.utf8(presented), key);
    }

    @Override
    public String toString() {
        return "AdminApiKey[****]";
    }
}
