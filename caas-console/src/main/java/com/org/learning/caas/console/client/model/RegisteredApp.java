package com.org.learning.caas.console.client.model;

import java.time.Instant;
import java.util.UUID;

import com.fasterxml.jackson.annotation.JsonIgnoreProperties;

/** The answer to a registration: the only time the full API key is shown. */
@JsonIgnoreProperties(ignoreUnknown = true)
public record RegisteredApp(UUID id, String name, String owner, String description, String apiKey,
        String apiKeyPrefix, Instant createdAt) {

    /** Never prints the key: only its prefix. */
    @Override
    public String toString() {
        return "RegisteredApp[id=" + id + ", name=" + name + ", apiKey=" + apiKeyPrefix + "****]";
    }
}
