package com.org.learning.caas.server.support;

import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import java.time.Instant;
import java.util.UUID;

import org.springframework.http.MediaType;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.ResultActions;
import org.springframework.test.web.servlet.request.MockHttpServletRequestBuilder;
import org.springframework.test.web.servlet.request.MockMvcRequestBuilders;

import com.jayway.jsonpath.JsonPath;
import com.org.learning.caas.server.security.ApiKeyInterceptor;

/** Request helpers shared by the API tests. */
public class ApiFixtures {

    /** A registered application and the API key it was given. */
    public record App(UUID id, String apiKey) {
    }

    private final MockMvc mvc;

    public ApiFixtures(MockMvc mvc) {
        this.mvc = mvc;
    }

    /** Lets tests write JSON with single quotes: {@code json("{'name':'x'}")}. */
    public static String json(String singleQuoted) {
        return singleQuoted.replace('\'', '"');
    }

    /** A JSON POST; a null {@code apiKey} sends no API-key header. */
    public ResultActions post(String path, String apiKey, String json) throws Exception {
        return mvc.perform(withKey(MockMvcRequestBuilders.post(path), apiKey)
                .contentType(MediaType.APPLICATION_JSON)
                .content(json));
    }

    public ResultActions get(String path, String apiKey) throws Exception {
        return mvc.perform(withKey(MockMvcRequestBuilders.get(path), apiKey));
    }

    public App registerApp() throws Exception {
        String body = post("/api/v1/admin/apps", IntegrationTest.ADMIN_KEY,
                        json("{'name':'app-%s','owner':'team'}".formatted(UUID.randomUUID())))
                .andExpect(status().isCreated())
                .andReturn().getResponse().getContentAsString();
        return new App(UUID.fromString(JsonPath.read(body, "$.id")), JsonPath.read(body, "$.apiKey"));
    }

    /** Creates a key through the admin API and returns its alias. */
    public String createKey(UUID appId, String profile, String environment, int validityYears) throws Exception {
        String body = post("/api/v1/admin/apps/" + appId + "/keys", IntegrationTest.ADMIN_KEY,
                        json("{'profile':'%s','environment':'%s','validityYears':%d}"
                                .formatted(profile, environment, validityYears)))
                .andExpect(status().isCreated())
                .andReturn().getResponse().getContentAsString();
        return JsonPath.read(body, "$.alias");
    }

    /** Rotates a key through the admin API and returns the new alias. */
    public String rotate(String alias) throws Exception {
        String body = post("/api/v1/admin/keys/" + alias + "/rotate", IntegrationTest.ADMIN_KEY, "{}")
                .andExpect(status().isCreated())
                .andReturn().getResponse().getContentAsString();
        return JsonPath.read(body, "$.alias");
    }

    /** Rotates a key and ends the old one's grace at {@code oldKeyExpiresAt}; returns the new alias. */
    public String rotate(String alias, Instant oldKeyExpiresAt) throws Exception {
        String body = post("/api/v1/admin/keys/" + alias + "/rotate", IntegrationTest.ADMIN_KEY,
                        json("{'oldKeyExpiresAt':'%s'}".formatted(oldKeyExpiresAt)))
                .andExpect(status().isCreated())
                .andReturn().getResponse().getContentAsString();
        return JsonPath.read(body, "$.alias");
    }

    /** Signs through the crypto API with the application's key and returns the detached JWS. */
    public String sign(App app, String alias, String messageB64) throws Exception {
        String body = post("/api/v1/crypto/sign", app.apiKey(),
                        json("{'keyAlias':'%s','message':'%s'}".formatted(alias, messageB64)))
                .andExpect(status().isOk())
                .andReturn().getResponse().getContentAsString();
        return JsonPath.read(body, "$.signature");
    }

    /** Encrypts through the crypto API with the application's key and returns the token. */
    public String encrypt(App app, String alias, String plaintextB64) throws Exception {
        String body = post("/api/v1/crypto/encrypt", app.apiKey(),
                        json("{'keyAlias':'%s','plaintext':'%s'}".formatted(alias, plaintextB64)))
                .andExpect(status().isOk())
                .andReturn().getResponse().getContentAsString();
        return JsonPath.read(body, "$.ciphertext");
    }

    /**
     * Changes the character 5 places from the end, inside the tag ({@code A} and {@code B} swap, anything else
     * becomes {@code A}). The last base64url character can carry only padding bits, so changing it might not change
     * the bytes.
     */
    public static String tamper(String token) {
        int i = token.length() - 5;
        char replacement = token.charAt(i) == 'A' ? 'B' : 'A';
        return token.substring(0, i) + replacement + token.substring(i + 1);
    }

    private static MockHttpServletRequestBuilder withKey(MockHttpServletRequestBuilder request, String apiKey) {
        return apiKey == null ? request : request.header(ApiKeyInterceptor.HEADER, apiKey);
    }
}
