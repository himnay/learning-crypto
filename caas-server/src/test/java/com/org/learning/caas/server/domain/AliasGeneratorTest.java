package com.org.learning.caas.server.domain;

import static org.assertj.core.api.Assertions.assertThat;

import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.Set;
import java.util.stream.Collectors;
import java.util.stream.IntStream;

import org.junit.jupiter.api.Test;

class AliasGeneratorTest {

    @Test
    void formatsUtcTimestampAndStaysUniqueWithinOneMillisecond() {
        var gen = new AliasGenerator(Clock.fixed(Instant.parse("2026-12-09T17:10:50.847Z"), ZoneOffset.UTC));
        assertThat(gen.next()).isEqualTo("20261209171050847");
        assertThat(gen.next()).isEqualTo("20261209171050848");
    }

    @Test
    void thousandAliasesAreDistinctSeventeenDigitStrings() {
        var gen = new AliasGenerator(Clock.systemUTC());
        Set<String> aliases = IntStream.range(0, 1000).mapToObj(i -> gen.next()).collect(Collectors.toSet());
        assertThat(aliases).hasSize(1000).allMatch(a -> a.matches("\\d{17}"));
    }
}
