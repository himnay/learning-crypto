package com.org.learning.caas.server.service;

import java.time.Instant;
import java.util.List;

import com.org.learning.caas.server.domain.KeyLifecycle;
import com.org.learning.caas.server.domain.KeyRecord;

/** How many of an application's keys are in each status now, and how many Active ones are due for rotation. */
public record KeyCounts(int active, int grace, int expired, int disabled, int rotationDue) {

    public static KeyCounts of(List<KeyRecord> keys, Instant now) {
        int active = 0;
        int grace = 0;
        int expired = 0;
        int disabled = 0;
        int rotationDue = 0;
        for (KeyRecord key : keys) {
            switch (KeyLifecycle.statusOf(key, now)) {
                case ACTIVE -> active++;
                case GRACE -> grace++;
                case EXPIRED -> expired++;
                case DISABLED -> disabled++;
            }
            if (KeyLifecycle.rotationDue(key, now)) {
                rotationDue++;
            }
        }
        return new KeyCounts(active, grace, expired, disabled, rotationDue);
    }
}
