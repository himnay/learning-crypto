package com.org.learning.caas.server.dev;

import static org.assertj.core.api.Assertions.assertThat;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.context.ApplicationContext;

import com.org.learning.caas.server.support.IntegrationTest;

/** The shared test context runs without the dev profile, like every deployment outside a developer's machine. */
class DemoDataOutsideDevTest extends IntegrationTest {

    @Autowired
    ApplicationContext context;

    @Test
    void withoutTheDevProfileThereIsNoDemoData() {
        assertThat(context.getBeanNamesForType(DemoData.class)).isEmpty();
        assertThat(jdbc.sql("select count(*) from application where name like 'demo-%'").query(Long.class).single())
                .isZero();
    }
}
