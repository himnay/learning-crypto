package com.org.learning.caas.console.web;

import static com.org.learning.caas.console.support.FakeCaasServerClient.NOW;
import static org.assertj.core.api.Assertions.assertThat;

import java.time.Clock;
import java.time.Duration;
import java.time.ZoneOffset;

import org.junit.jupiter.api.Test;

class DateFormatsTest {

    private final DateFormats dates = new DateFormats(Clock.fixed(NOW, ZoneOffset.UTC));

    @Test
    void daysLeftCountsWholeDaysAndSaysWhenNoneAreLeft() {
        assertThat(dates.daysLeft(NOW.plus(Duration.ofDays(36).plusHours(21)))).isEqualTo("36 days");
        assertThat(dates.daysLeft(NOW.plus(Duration.ofHours(30)))).isEqualTo("1 day");
        assertThat(dates.daysLeft(NOW.plus(Duration.ofHours(3)))).isEqualTo("less than a day");
        assertThat(dates.daysLeft(NOW)).isEqualTo("expired");
        assertThat(dates.daysLeft(NOW.minus(Duration.ofDays(5)))).isEqualTo("expired");
    }
}
