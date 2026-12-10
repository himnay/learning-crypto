package com.org.learning.caas.console.web;

import java.time.Clock;
import java.time.Instant;
import java.time.format.DateTimeFormatter;
import java.time.temporal.ChronoUnit;
import java.util.Locale;

import org.springframework.stereotype.Component;

/** Dates as the pages show them, in the clock's zone: templates call it as {@code @dates}. */
@Component("dates")
public class DateFormats {

    private static final DateTimeFormatter DAY = DateTimeFormatter.ofPattern("dd MMM yyyy", Locale.ENGLISH);

    private final Clock clock;

    public DateFormats(Clock clock) {
        this.clock = clock;
    }

    /** {@code 09 DEC 2026}, or a dash when there is no date. */
    public String day(Instant instant) {
        return instant == null ? "—" : DAY.format(instant.atZone(clock.getZone())).toUpperCase(Locale.ENGLISH);
    }

    /** Whole days from now until {@code instant}; negative once it has passed. */
    public long daysUntil(Instant instant) {
        return ChronoUnit.DAYS.between(clock.instant(), instant);
    }
}
