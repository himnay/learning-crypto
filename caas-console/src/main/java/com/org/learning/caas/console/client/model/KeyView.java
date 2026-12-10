package com.org.learning.caas.console.client.model;

import java.time.Instant;
import java.util.List;
import java.util.UUID;

import com.fasterxml.jackson.annotation.JsonIgnoreProperties;

/** A key's inventory fields, exactly as caas-server's {@code KeyView} gives them. */
@JsonIgnoreProperties(ignoreUnknown = true)
public record KeyView(String alias, UUID applicationId, String profile, String format, List<String> usage,
        String status, boolean rotationDue, String environment, String description, Instant effectiveAt,
        Instant expiresAt, int validityYears, String rotatedFrom, String rotatedTo, Instant rotatedAt,
        Instant createdAt, Instant updatedAt) {
}
