package com.org.learning.caas.server.domain;

import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;

/** The key lifecycle rules: status, the rotation-due hint, what each status allows, and expiry dates. */
public final class KeyLifecycle {

    /** An Active key is due for rotation once its expiry is this close. */
    public static final Duration ROTATION_DUE_WINDOW = Duration.ofDays(90);

    private KeyLifecycle() {
    }

    /** Expired wins over Disabled, Disabled over Grace (rotated), and Grace over Active. */
    public static KeyStatus statusOf(KeyRecord key, Instant now) {
        if (!now.isBefore(key.expiresAt())) {
            return KeyStatus.EXPIRED;
        }
        if (key.disabled()) {
            return KeyStatus.DISABLED;
        }
        if (key.rotatedTo() != null) {
            return KeyStatus.GRACE;
        }
        return KeyStatus.ACTIVE;
    }

    public static boolean rotationDue(KeyRecord key, Instant now) {
        return statusOf(key, now) == KeyStatus.ACTIVE && !key.expiresAt().isAfter(now.plus(ROTATION_DUE_WINDOW));
    }

    /** Active allows everything; Grace allows only decrypt, verify and unwrap; Expired and Disabled allow nothing. */
    public static boolean allows(KeyStatus status, Direction direction) {
        return switch (status) {
            case ACTIVE -> true;
            case GRACE -> direction == Direction.UNPROTECT;
            case EXPIRED, DISABLED -> false;
        };
    }

    /** Calendar years in UTC: a key effective on 29 February expires on 28 February. */
    public static Instant expiryFor(Instant effectiveAt, int validityYears) {
        return effectiveAt.atZone(ZoneOffset.UTC).plusYears(validityYears).toInstant();
    }
}
