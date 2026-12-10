package com.org.learning.caas.server.api;

import java.time.Instant;
import java.util.List;
import java.util.UUID;

import com.org.learning.caas.server.domain.KeyLifecycle;
import com.org.learning.caas.server.domain.KeyRecord;

/**
 * A key as the API shows it: its inventory fields and its status now, never its material or the master key that
 * wraps it.
 */
public record KeyView(String alias, UUID applicationId, String profile, String format, List<String> usage,
        String status, boolean rotationDue, String environment, String description, Instant effectiveAt,
        Instant expiresAt, int validityYears, String rotatedFrom, String rotatedTo, Instant rotatedAt,
        Instant createdAt, Instant updatedAt) {

    public static KeyView from(KeyRecord key, Instant now) {
        return new KeyView(key.alias(), key.applicationId(), key.profile().code(), key.profile().format(),
                key.profile().usage().operations(), KeyLifecycle.statusOf(key, now).name(),
                KeyLifecycle.rotationDue(key, now), key.environment().name(), key.description(), key.effectiveAt(),
                key.expiresAt(), key.validityYears(), key.rotatedFrom(), key.rotatedTo(), key.rotatedAt(),
                key.createdAt(), key.updatedAt());
    }
}
