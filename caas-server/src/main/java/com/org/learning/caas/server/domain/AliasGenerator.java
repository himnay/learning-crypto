package com.org.learning.caas.server.domain;

import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;

import org.springframework.stereotype.Component;

/**
 * A key alias is its UTC creation time to the millisecond, {@code yyyyMMddHHmmssSSS}. Aliases asked for within the
 * same millisecond get consecutive values, so one generator never repeats itself.
 */
@Component
public final class AliasGenerator {

    private static final DateTimeFormatter FORMAT =
            DateTimeFormatter.ofPattern("uuuuMMddHHmmssSSS").withZone(ZoneOffset.UTC);

    private final Clock clock;
    private long last;

    public AliasGenerator(Clock clock) {
        this.clock = clock;
    }

    public synchronized String next() {
        last = Math.max(clock.millis(), last + 1);
        return FORMAT.format(Instant.ofEpochMilli(last));
    }
}
