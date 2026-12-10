package com.org.learning.caas.server;

import static org.assertj.core.api.Assertions.assertThat;

import org.junit.jupiter.api.Test;

import com.org.learning.caas.server.support.IntegrationTest;

class SchemaTest extends IntegrationTest {

    @Test
    void flywayCreatesBothTables() {
        assertThat(jdbc.sql("select count(*) from information_schema.tables "
                + "where table_name in ('application', 'crypto_key')").query(Long.class).single()).isEqualTo(2L);
    }

    @Test
    void environmentIsConstrainedToTheFourNames() {
        assertThat(jdbc.sql("select pg_get_constraintdef(oid) from pg_constraint "
                + "where conname = 'crypto_key_environment_check'").query(String.class).single())
                .contains("DEV", "SIT", "UAT", "PROD");
    }
}
