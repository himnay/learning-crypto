package com.org.learning.caas.server.domain;

/** A key's status. It is never stored: {@link KeyLifecycle#statusOf} computes it from the record and the clock. */
public enum KeyStatus {
    ACTIVE, GRACE, EXPIRED, DISABLED
}
