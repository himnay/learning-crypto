package com.org.learning.caas.server.api.admin;

import java.time.Instant;
import java.util.UUID;

import com.org.learning.caas.server.domain.Application;
import com.org.learning.caas.server.security.ApiKeys;
import com.org.learning.caas.server.service.ApplicationSummary;
import com.org.learning.caas.server.service.KeyCounts;
import com.org.learning.caas.server.service.RegisteredApplication;

/** Request and response bodies of the admin API. */
public final class AdminDtos {

    private AdminDtos() {
    }

    public record RegisterApplicationRequest(String name, String owner, String description) {
    }

    public record CreateKeyRequest(String profile, String environment, Integer validityYears, String description) {
    }

    public record RotateKeyRequest(Integer validityYears) {
    }

    public record ApplicationResponse(UUID id, String name, String owner, String description, String apiKeyPrefix,
            KeyCounts keyCounts, Instant createdAt) {

        public static ApplicationResponse of(ApplicationSummary summary) {
            Application app = summary.application();
            return new ApplicationResponse(app.id(), app.name(), app.owner(), app.description(), app.apiKeyPrefix(),
                    summary.keyCounts(), app.createdAt());
        }
    }

    /** The only response that ever carries a full API key. */
    public record RegisteredApplicationResponse(UUID id, String name, String owner, String description, String apiKey,
            String apiKeyPrefix, Instant createdAt) {

        public static RegisteredApplicationResponse of(RegisteredApplication registered) {
            Application app = registered.application();
            return new RegisteredApplicationResponse(app.id(), app.name(), app.owner(), app.description(),
                    registered.apiKey(), app.apiKeyPrefix(), app.createdAt());
        }

        /** Never prints the key: only its stored prefix. */
        @Override
        public String toString() {
            return "RegisteredApplicationResponse[id=" + id + ", name=" + name + ", apiKey=" + ApiKeys.prefix(apiKey)
                    + "****]";
        }
    }
}
