package com.org.learning.caas.server.domain;

import java.time.Instant;
import java.util.UUID;

/**
 * A key as stored. Its material is wrapped under the master key and is never held here in plain form. The status
 * is not stored: {@link KeyLifecycle#statusOf} computes it.
 */
public record KeyRecord(String alias, UUID applicationId, KeyProfile profile, Environment environment,
        String description, Instant effectiveAt, Instant expiresAt, int validityYears, boolean disabled,
        String rotatedFrom, String rotatedTo, Instant rotatedAt, byte[] wrappedMaterial, String masterKeyAlias,
        Instant createdAt, Instant updatedAt) {
}
