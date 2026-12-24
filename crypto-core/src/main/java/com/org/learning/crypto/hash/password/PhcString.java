package com.org.learning.crypto.hash.password;

import java.util.Base64;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.stream.Collectors;

/**
 * The PHC string format: the de-facto way to store a password hash together with everything needed to verify it.
 * <pre>
 *   $argon2id$v=19$m=19456,t=2,p=1$&lt;salt&gt;$&lt;hash&gt;
 *    └ id    └ version └ parameters  └ unpadded standard Base64
 * </pre>
 * Keeping the parameters inside every stored hash lets you raise the cost later: old hashes still verify with
 * their own parameters, and get re-hashed with the new ones at the next login.
 *
 * @param id      algorithm id, for example {@code argon2id}
 * @param version algorithm version, or {@code null} when the format has none
 * @param params  algorithm parameters, in order
 * @param salt    the per-password random salt
 * @param hash    the derived hash
 */
public record PhcString(String id, Integer version, Map<String, String> params, byte[] salt, byte[] hash) {

    private static final Base64.Encoder ENCODER = Base64.getEncoder().withoutPadding();
    private static final Base64.Decoder DECODER = Base64.getDecoder(); // accepts input without padding

    public PhcString {
        params = Collections.unmodifiableMap(new LinkedHashMap<>(params));
        salt = salt.clone();
        hash = hash.clone();
    }

    @Override
    public byte[] salt() {
        return salt.clone();
    }

    @Override
    public byte[] hash() {
        return hash.clone();
    }

    /** Error messages never repeat {@code encoded}: they end up in logs, and it holds the salt and the hash. */
    public static PhcString parse(String encoded) {
        String[] parts = encoded.split("\\$");
        // "$id$v=19$params$salt$hash".split("\\$") gives ["", id, "v=19", params, salt, hash]
        if (parts.length < 5 || !parts[0].isEmpty()) {
            throw new IllegalArgumentException("not a PHC string: it must look like $id$v=…$params$salt$hash");
        }
        int next = 1;
        String id = parts[next++];
        Integer version = null;
        if (parts[next].startsWith("v=")) {
            version = Integer.valueOf(parts[next++].substring(2));
        }
        Map<String, String> params = new LinkedHashMap<>();
        for (String pair : parts[next++].split(",")) {
            String[] keyValue = pair.split("=", 2);
            if (keyValue.length != 2) {
                throw new IllegalArgumentException("bad PHC parameters: expected name=value pairs");
            }
            params.put(keyValue[0], keyValue[1]);
        }
        if (parts.length != next + 2) {
            throw new IllegalArgumentException("a PHC string ends with exactly a salt and a hash");
        }
        return new PhcString(id, version, params, DECODER.decode(parts[next]), DECODER.decode(parts[next + 1]));
    }

    public int intParam(String name) {
        String value = params.get(name);
        if (value == null) {
            throw new IllegalArgumentException("PHC string of " + id + " has no '" + name + "' parameter");
        }
        return Integer.parseInt(value);
    }

    @Override
    public String toString() {
        StringBuilder out = new StringBuilder("$").append(id);
        if (version != null) {
            out.append("$v=").append(version);
        }
        out.append('$').append(params.entrySet().stream()
                .map(entry -> entry.getKey() + "=" + entry.getValue())
                .collect(Collectors.joining(",")));
        return out.append('$').append(ENCODER.encodeToString(salt))
                .append('$').append(ENCODER.encodeToString(hash))
                .toString();
    }
}
