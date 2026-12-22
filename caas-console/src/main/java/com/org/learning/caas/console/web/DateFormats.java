package com.org.learning.caas.console.web;

import java.time.Clock;
import java.time.Instant;
import java.time.LocalDate;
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

    /** The calendar day of {@code instant}; printed, it is the {@code 2026-12-09} a date input takes. */
    public LocalDate dateOf(Instant instant) {
        return LocalDate.ofInstant(instant, clock.getZone());
    }

    public LocalDate today() {
        return dateOf(clock.instant());
    }

    /** The last millisecond of {@code date}, so that a key valid until that day works for all of it. */
    public Instant endOf(LocalDate date) {
        return date.plusDays(1).atStartOfDay(clock.getZone()).toInstant().minusMillis(1);
    }

    /** Whole days from now until {@code instant}; negative once it has passed. */
    public long daysUntil(Instant instant) {
        return ChronoUnit.DAYS.between(clock.instant(), instant);
    }

    /** Time left before {@code expiry}: {@code 36 days}, {@code 1 day}, {@code less than a day} or {@code expired}. */
    public String daysLeft(Instant expiry) {
        if (!expiry.isAfter(clock.instant())) {
            return "expired";
        }
        long days = daysUntil(expiry);
        if (days == 0) {
            return "less than a day";
        }
        return days == 1 ? "1 day" : days + " days";
    }
}
