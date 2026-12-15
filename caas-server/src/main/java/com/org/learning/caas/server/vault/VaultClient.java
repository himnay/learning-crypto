package com.org.learning.caas.server.vault;

import java.net.http.HttpClient;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.function.Function;

import org.springframework.http.MediaType;
import org.springframework.http.client.JdkClientHttpRequestFactory;
import org.springframework.web.client.HttpClientErrorException;
import org.springframework.web.client.ResourceAccessException;
import org.springframework.web.client.RestClient;
import org.springframework.web.client.RestClientResponseException;

import com.fasterxml.jackson.annotation.JsonProperty;

/**
 * caas-server's way into Vault, over Vault's HTTP API: Transit to wrap and unwrap key material, and the key-value
 * store (version 2) for secrets. It signs in with AppRole and keeps the token. When Vault refuses the token (it
 * expired, or someone revoked it), it signs in again and repeats the request once; Vault answers 403 for a request its
 * policy forbids too, so that one is simply refused twice.
 */
public class VaultClient {

    private static final String TOKEN = "X-Vault-Token";

    private final String address;
    private final String roleId;
    private final String secretId;
    private final RestClient http;
    private volatile String token;

    public VaultClient(String address, String roleId, String secretId) {
        this.address = address;
        this.roleId = roleId;
        this.secretId = secretId;
        var requests = new JdkClientHttpRequestFactory(
                HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(5)).build());
        requests.setReadTimeout(Duration.ofSeconds(10));
        this.http = RestClient.builder().baseUrl(address).requestFactory(requests).build();
    }

    /** Transit encrypt: returns Vault's ciphertext, {@code vault:v<key version>:<base64>}. */
    public String encrypt(String key, byte[] plaintext) {
        Map<String, String> body = Map.of("plaintext", Base64.getEncoder().encodeToString(plaintext));
        return call("encrypt with the Transit key " + key, token -> http.post()
                .uri("/v1/transit/encrypt/{key}", key).header(TOKEN, token)
                .contentType(MediaType.APPLICATION_JSON).body(body)
                .retrieve().body(CiphertextReply.class)).data().ciphertext();
    }

    /** Transit decrypt, with whichever version of the key the ciphertext names. */
    public byte[] decrypt(String key, String ciphertext) {
        Map<String, String> body = Map.of("ciphertext", ciphertext);
        String plaintext = call("decrypt with the Transit key " + key, token -> http.post()
                .uri("/v1/transit/decrypt/{key}", key).header(TOKEN, token)
                .contentType(MediaType.APPLICATION_JSON).body(body)
                .retrieve().body(PlaintextReply.class)).data().plaintext();
        return Base64.getDecoder().decode(plaintext);
    }

    /**
     * Transit rewrap, in one request for all of them: each ciphertext comes back under the newest version of the key,
     * in the same order. The plaintext never leaves Vault.
     */
    public List<String> rewrap(String key, List<String> ciphertexts) {
        if (ciphertexts.isEmpty()) {
            return List.of();
        }
        List<Map<String, String>> batch = ciphertexts.stream().map(c -> Map.of("ciphertext", c)).toList();
        Map<String, Object> body = Map.of("batch_input", batch);
        List<BatchResult> results = call("rewrap with the Transit key " + key, token -> http.post()
                .uri("/v1/transit/rewrap/{key}", key).header(TOKEN, token)
                .contentType(MediaType.APPLICATION_JSON).body(body)
                .retrieve().body(BatchReply.class)).data().batchResults();
        List<String> rewrapped = new ArrayList<>(results.size());
        for (BatchResult result : results) {
            if (result.error() != null && !result.error().isEmpty()) {
                throw new VaultException("Vault at " + address + " could not rewrap a ciphertext with the Transit key "
                        + key + ": " + result.error());
            }
            rewrapped.add(result.ciphertext());
        }
        return rewrapped;
    }

    /**
     * The fields of a key-value (version 2) entry, by its path as the {@code vault kv} command writes it:
     * {@code secret/caas/server} is the entry {@code caas/server} on the mount {@code secret}.
     */
    public Map<String, String> readSecret(String path) {
        int slash = path.indexOf('/');
        if (slash <= 0 || slash == path.length() - 1) {
            throw new IllegalArgumentException("a key-value path is <mount>/<entry>, like secret/caas/server: " + path);
        }
        String uri = "/v1/" + path.substring(0, slash) + "/data/" + path.substring(slash + 1);
        return call("read " + path, token -> http.get().uri(uri).header(TOKEN, token)
                .retrieve().body(SecretReply.class)).data().data();
    }

    private <T> T call(String action, Function<String, T> request) {
        try {
            String used = token();
            try {
                return request.apply(used);
            } catch (HttpClientErrorException.Forbidden e) {
                forget(used);
                return request.apply(token());
            }
        } catch (RestClientResponseException e) {
            throw new VaultException("Vault at " + address + " refused to " + action + ": " + errors(e), e);
        } catch (ResourceAccessException e) {
            throw unreachable(action, e);
        }
    }

    private String token() {
        String current = token;
        if (current != null) {
            return current;
        }
        synchronized (this) {
            if (token == null) {
                token = login();
            }
            return token;
        }
    }

    /** Drops the token only if it is still the one that failed, so a token another thread just got is kept. */
    private synchronized void forget(String failed) {
        if (failed.equals(token)) {
            token = null;
        }
    }

    private String login() {
        Map<String, String> body = Map.of("role_id", roleId, "secret_id", secretId);
        try {
            return http.post().uri("/v1/auth/approle/login").contentType(MediaType.APPLICATION_JSON).body(body)
                    .retrieve().body(LoginReply.class).auth().clientToken();
        } catch (RestClientResponseException e) {
            throw new VaultException("Vault at " + address + " refused caas-server's AppRole login (role id " + roleId
                    + "): " + errors(e), e);
        } catch (ResourceAccessException e) {
            throw unreachable("sign in with AppRole", e);
        }
    }

    private VaultException unreachable(String action, ResourceAccessException e) {
        return new VaultException("cannot reach Vault at " + address + " to " + action
                + "; is it running? (docker compose up -d)", e);
    }

    /** Vault's own explanation, from {@code {"errors": [...]}}; the status code if the body has none. */
    private static String errors(RestClientResponseException e) {
        try {
            ErrorReply reply = e.getResponseBodyAs(ErrorReply.class);
            if (reply != null && reply.errors() != null && !reply.errors().isEmpty()) {
                // Vault lists several errors over lines and tabs: keep them on one line of the log.
                return String.join("; ", reply.errors()).replaceAll("\\s+", " ").strip();
            }
        } catch (RuntimeException ignored) {
            // not Vault's JSON error body: fall through to the status code
        }
        return "HTTP " + e.getStatusCode().value();
    }

    record LoginReply(Auth auth) {
        record Auth(@JsonProperty("client_token") String clientToken) {
        }
    }

    record CiphertextReply(Data data) {
        record Data(String ciphertext) {
        }
    }

    record PlaintextReply(Data data) {
        record Data(String plaintext) {
        }
    }

    record BatchReply(Data data) {
        record Data(@JsonProperty("batch_results") List<BatchResult> batchResults) {
        }
    }

    record BatchResult(String ciphertext, String error) {
    }

    record SecretReply(Data data) {
        record Data(Map<String, String> data) {
        }
    }

    record ErrorReply(List<String> errors) {
    }
}
