package com.org.learning.caas.server.dev;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import java.time.Instant;
import java.util.UUID;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.context.ApplicationContext;

import com.org.learning.caas.server.domain.Application;
import com.org.learning.caas.server.persistence.ApplicationRepository;
import com.org.learning.caas.server.security.ApiKeys;
import com.org.learning.caas.server.support.IntegrationTest;

/** The shared test context runs without the dev profile, like every deployment outside a developer's machine. */
class DemoDataOutsideDevTest extends IntegrationTest {

    @Autowired
    ApplicationContext context;

    @Autowired
    ApplicationRepository applications;

    @Test
    void withoutTheDevProfileThereIsNoDemoData() {
        assertThat(context.getBeanNamesForType(DemoData.class)).isEmpty();
        assertThat(jdbc.sql("select count(*) from application where name like 'demo-%'").query(Long.class).single())
                .isZero();
    }

    /**
     * Demo data stays in the database after a dev run, and a server started later without the profile can use the same
     * database. The demo API key is printed in the README, so outside the dev profile it must open nothing.
     */
    @Test
    void theDemoApiKeyOpensNothingWithoutTheDevProfile() throws Exception {
        Instant now = clock.instant();
        applications.insert(new Application(UUID.randomUUID(), "trading-partner", "global-information-security",
                "Left behind by a dev run", ApiKeys.hash(DemoData.DEMO_API_KEY), ApiKeys.prefix(DemoData.DEMO_API_KEY),
                now, now));

        fixtures.get("/api/v1/keys", DemoData.DEMO_API_KEY).andExpect(status().isUnauthorized());
    }
}
