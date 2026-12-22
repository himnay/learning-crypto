package com.org.learning.caas.server.api.admin;

import java.time.Instant;
import java.util.UUID;

import com.org.learning.caas.server.domain.Application;
import com.org.learning.caas.server.security.ApiKeys;
import com.org.learning.caas.server.service.ApplicationSummary;
import com.org.learning.caas.server.service.KeyCounts;
import com.org.learning.caas.server.service.RegisteredApplication;

import io.swagger.v3.oas.annotations.media.Schema;

/** Request and response bodies of the admin API. */
public final class AdminDtos {

    private AdminDtos() {
    }

    public record RegisterApplicationRequest(@Schema(example = "payments-api") String name,
            @Schema(example = "payments-team") String owner, @Schema(example = "Card payments") String description) {
    }

    public record CreateKeyRequest(
            @Schema(description = "JWE-A128KW, JWE-A256KW, HMAC-SHA256, HMAC-SHA384, HMAC-SHA512 or AES256-KW",
                    example = "JWE-A256KW") String profile,
            @Schema(description = "DEV, SIT, UAT or PROD", example = "DEV") String environment,
            @Schema(description = "1 or 2", example = "1") Integer validityYears,
            @Schema(example = "Encrypts card numbers") String description) {
    }

    public record RotateKeyRequest(
            @Schema(description = "1 or 2; defaults to the old key's validity", example = "1") Integer validityYears,
            @Schema(description = "When the old key stops verifying, decrypting and unwrapping. Defaults to its own "
                    + "expiry, and can only be earlier. It can't be changed later", example = "2027-03-31T23:59:59Z")
            Instant oldKeyExpiresAt) {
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
    public record RegisteredApplicationResponse(UUID id, String name, String owner, String description,
            @Schema(description = "The full API key. Shown only in this response: store it now") String apiKey,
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
