package com.org.learning.caas.console.config;

import static org.assertj.core.api.Assertions.assertThat;

import java.time.Duration;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.http.client.HttpClientSettings;

import com.org.learning.caas.console.support.ConsolePageTest;

/** The JDK's HTTP client waits forever by default, so a caas-server that hangs would hang every console page too. */
class ServerTimeoutsTest extends ConsolePageTest {

    @Autowired
    HttpClientSettings settings;

    @Test
    void callsToTheServerGiveUp() {
        assertThat(settings.connectTimeout()).isEqualTo(Duration.ofSeconds(2));
        assertThat(settings.readTimeout()).isEqualTo(Duration.ofSeconds(10));
    }
}
