package com.org.learning.caas.server.domain;

import java.time.Instant;
import java.util.UUID;

/** A registered application. Only the SHA-256 hash and the prefix of its API key are stored. */
public record Application(UUID id, String name, String owner, String description, String apiKeyHash,
        String apiKeyPrefix, Instant createdAt, Instant updatedAt) {
}
