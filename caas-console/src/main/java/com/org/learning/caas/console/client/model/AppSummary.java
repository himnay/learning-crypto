package com.org.learning.caas.console.client.model;

import java.time.Instant;
import java.util.UUID;

import com.fasterxml.jackson.annotation.JsonIgnoreProperties;

/** An application as the admin API lists it, with its key counts. */
@JsonIgnoreProperties(ignoreUnknown = true)
public record AppSummary(UUID id, String name, String owner, String description, String apiKeyPrefix,
        KeyCounts keyCounts, Instant createdAt) {
}
