package com.org.learning.caas.console.support;

import java.time.Clock;
import java.time.ZoneOffset;

import org.springframework.boot.test.context.TestConfiguration;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Primary;

/** Replaces the CaaS server with {@link FakeCaasServerClient} and fixes the clock at 2026-12-09T12:00:00Z (UTC). */
@TestConfiguration(proxyBeanMethods = false)
public class ConsoleTestConfig {

    @Bean
    @Primary
    FakeCaasServerClient fakeCaasServerClient() {
        return new FakeCaasServerClient();
    }

    @Bean
    @Primary
    Clock fixedClock() {
        return Clock.fixed(FakeCaasServerClient.NOW, ZoneOffset.UTC);
    }
}
