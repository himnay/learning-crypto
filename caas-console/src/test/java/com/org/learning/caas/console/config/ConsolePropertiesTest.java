package com.org.learning.caas.console.config;

import static org.assertj.core.api.Assertions.assertThat;

import org.junit.jupiter.api.Test;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;

class ConsolePropertiesTest {

    private final ApplicationContextRunner runner = new ApplicationContextRunner().withUserConfiguration(Bind.class)
            .withPropertyValues("caas.console.server-base-url=http://localhost:8080");

    @EnableConfigurationProperties(ConsoleProperties.class)
    static class Bind {
    }

    @Test
    void startupFailsWithoutAdminKey() {
        runner.run(ctx -> {
            assertThat(ctx).hasFailed();
            assertThat(ctx.getStartupFailure()).rootCause().hasMessageContaining("adminApiKey");
        });
    }

    @Test
    void toStringNeverPrintsTheAdminKey() {
        assertThat(new ConsoleProperties("http://localhost:8080", "s3cret-admin-key").toString())
                .doesNotContain("s3cret-admin-key");
    }
}
