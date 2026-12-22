package com.org.learning.caas.console.client;

import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.function.Supplier;

import org.springframework.core.ParameterizedTypeReference;
import org.springframework.http.MediaType;
import org.springframework.web.client.ResourceAccessException;
import org.springframework.web.client.RestClient;
import org.springframework.web.client.RestClientResponseException;

import com.fasterxml.jackson.annotation.JsonIgnoreProperties;
import com.org.learning.caas.console.client.model.AppSummary;
import com.org.learning.caas.console.client.model.KeyView;
import com.org.learning.caas.console.client.model.RegisteredApp;

/**
 * Calls the caas-server admin endpoints. The {@link RestClient} it is given already carries the base URL and the
 * admin key.
 */
public class RestCaasServerClient implements CaasServerClient {

    private static final ParameterizedTypeReference<List<AppSummary>> APPS = new ParameterizedTypeReference<>() {
    };
    private static final ParameterizedTypeReference<List<KeyView>> KEYS = new ParameterizedTypeReference<>() {
    };

    private final RestClient rest;

    public RestCaasServerClient(RestClient restClient) {
        this.rest = restClient;
    }

    @Override
    public List<AppSummary> listApplications() {
        return call(() -> rest.get().uri("/api/v1/admin/apps").retrieve().body(APPS));
    }

    @Override
    public AppSummary getApplication(UUID id) {
        return call(() -> rest.get().uri("/api/v1/admin/apps/{id}", id).retrieve().body(AppSummary.class));
    }

    @Override
    public RegisteredApp registerApplication(String name, String owner, String description) {
        return call(() -> rest.post().uri("/api/v1/admin/apps").contentType(MediaType.APPLICATION_JSON)
                .body(new RegisterBody(name, owner, description)).retrieve().body(RegisteredApp.class));
    }

    /** Filter values travel as URI variables, so they are always encoded. */
    @Override
    public List<KeyView> listKeys(UUID appId, String environment, String status, String profile) {
        Map<String, Object> variables = new LinkedHashMap<>();
        variables.put("appId", appId);
        return call(() -> rest.get().uri(uri -> {
            uri.path("/api/v1/admin/apps/{appId}/keys");
            Map<String, String> filters = new LinkedHashMap<>();
            filters.put("environment", environment);
            filters.put("status", status);
            filters.put("profile", profile);
            filters.forEach((name, value) -> {
                if (value != null && !value.isBlank()) {
                    uri.queryParam(name, "{" + name + "}");
                    variables.put(name, value);
                }
            });
            return uri.build(variables);
        }).retrieve().body(KEYS));
    }

    @Override
    public KeyView getKey(String alias) {
        return call(() -> rest.get().uri("/api/v1/admin/keys/{alias}", alias).retrieve().body(KeyView.class));
    }

    @Override
    public KeyView createKey(UUID appId, String profile, String environment, int validityYears, String description) {
        return call(() -> rest.post().uri("/api/v1/admin/apps/{appId}/keys", appId)
                .contentType(MediaType.APPLICATION_JSON)
                .body(new CreateKeyBody(profile, environment, validityYears, description))
                .retrieve().body(KeyView.class));
    }

    @Override
    public KeyView rotateKey(String alias, int validityYears, Instant oldKeyExpiresAt) {
        return call(() -> rest.post().uri("/api/v1/admin/keys/{alias}/rotate", alias)
                .contentType(MediaType.APPLICATION_JSON)
                .body(new RotateKeyBody(validityYears, oldKeyExpiresAt))
                .retrieve().body(KeyView.class));
    }

    @Override
    public KeyView disableKey(String alias) {
        return call(() -> rest.post().uri("/api/v1/admin/keys/{alias}/disable", alias).retrieve().body(KeyView.class));
    }

    @Override
    public KeyView enableKey(String alias) {
        return call(() -> rest.post().uri("/api/v1/admin/keys/{alias}/enable", alias).retrieve().body(KeyView.class));
    }

    private static <T> T call(Supplier<T> request) {
        try {
            return request.get();
        } catch (RestClientResponseException e) {
            throw problem(e);
        } catch (ResourceAccessException e) {
            throw new CaasServerUnavailableException("the CaaS server can't be reached: " + e.getMessage(), e);
        }
    }

    /** The server's problem details; for an answer that isn't one, such as a proxy's error page, the status. */
    private static CaasServerException problem(RestClientResponseException e) {
        int status = e.getStatusCode().value();
        ProblemBody problem = readProblem(e);
        String detail = problem.detail() != null ? problem.detail() : "the CaaS server answered HTTP " + status;
        return new CaasServerException(status, problem.code(), detail);
    }

    private static ProblemBody readProblem(RestClientResponseException e) {
        try {
            ProblemBody problem = e.getResponseBodyAs(ProblemBody.class);
            return problem != null ? problem : new ProblemBody(null, null);
        } catch (RuntimeException notProblemDetails) {
            return new ProblemBody(null, null);
        }
    }

    record RegisterBody(String name, String owner, String description) {
    }

    record CreateKeyBody(String profile, String environment, int validityYears, String description) {
    }

    record RotateKeyBody(int validityYears, Instant oldKeyExpiresAt) {
    }

    /** The two members of the server's problem details that the console shows. */
    @JsonIgnoreProperties(ignoreUnknown = true)
    record ProblemBody(String code, String detail) {
    }
}
