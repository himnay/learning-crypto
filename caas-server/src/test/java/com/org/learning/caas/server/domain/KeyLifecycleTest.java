package com.org.learning.caas.server.domain;

import static com.org.learning.caas.server.domain.Direction.PROTECT;
import static com.org.learning.caas.server.domain.Direction.UNPROTECT;
import static com.org.learning.caas.server.domain.KeyLifecycle.allows;
import static com.org.learning.caas.server.domain.KeyLifecycle.expiryFor;
import static com.org.learning.caas.server.domain.KeyLifecycle.rotationDue;
import static com.org.learning.caas.server.domain.KeyLifecycle.statusOf;
import static com.org.learning.caas.server.domain.KeyStatus.ACTIVE;
import static com.org.learning.caas.server.domain.KeyStatus.DISABLED;
import static com.org.learning.caas.server.domain.KeyStatus.EXPIRED;
import static com.org.learning.caas.server.domain.KeyStatus.GRACE;
import static org.assertj.core.api.Assertions.assertThat;

import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.UUID;

import org.junit.jupiter.api.Test;

class KeyLifecycleTest {

    static final Instant T0 = Instant.parse("2026-12-09T12:00:00Z");

    static KeyRecord key(Instant expiresAt, boolean disabled, String rotatedTo) {
        return new KeyRecord("19990000000000001", UUID.randomUUID(), KeyProfile.JWE_A256KW, Environment.DEV, null,
                T0.minus(Duration.ofDays(1)), expiresAt, 1, disabled, null, rotatedTo, null, new byte[40],
                "caas-master", T0, T0);
    }

    @Test
    void activeBeforeExpiry() {
        assertThat(statusOf(key(T0.plusSeconds(1), false, null), T0)).isEqualTo(ACTIVE);
    }

    @Test
    void expiredExactlyAtExpiresAt() {
        assertThat(statusOf(key(T0, false, null), T0)).isEqualTo(EXPIRED);
    }

    @Test
    void expiredWinsOverDisabledAndGrace() {
        assertThat(statusOf(key(T0, true, "19990000000000002"), T0)).isEqualTo(EXPIRED);
    }

    @Test
    void disabledWinsOverGrace() {
        assertThat(statusOf(key(T0.plusSeconds(60), true, "19990000000000002"), T0)).isEqualTo(DISABLED);
    }

    @Test
    void rotatedKeyIsInGrace() {
        assertThat(statusOf(key(T0.plusSeconds(60), false, "19990000000000002"), T0)).isEqualTo(GRACE);
    }

    @Test
    void rotationDueFromNinetyDaysOut() {
        assertThat(rotationDue(key(T0.plus(Duration.ofDays(90)), false, null), T0)).isTrue();
        assertThat(rotationDue(key(T0.plus(Duration.ofDays(91)), false, null), T0)).isFalse();
        assertThat(rotationDue(key(T0.plus(Duration.ofDays(10)), false, "19990000000000002"), T0)).isFalse();
    }

    @Test
    void allowsMatchesTheSpecMatrix() {
        assertThat(allows(ACTIVE, PROTECT)).isTrue();
        assertThat(allows(ACTIVE, UNPROTECT)).isTrue();
        assertThat(allows(GRACE, PROTECT)).isFalse();
        assertThat(allows(GRACE, UNPROTECT)).isTrue();
        for (KeyStatus s : List.of(EXPIRED, DISABLED)) {
            for (Direction d : Direction.values()) {
                assertThat(allows(s, d)).isFalse();
            }
        }
    }

    @Test
    void expiryAddsCalendarYearsInUtc() {
        assertThat(expiryFor(Instant.parse("2026-12-09T17:10:50.847Z"), 2))
                .isEqualTo(Instant.parse("2028-12-09T17:10:50.847Z"));
        assertThat(expiryFor(Instant.parse("2028-02-29T00:00:00Z"), 1)).isEqualTo(Instant.parse("2029-02-28T00:00:00Z"));
    }
}
