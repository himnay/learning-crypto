package com.org.learning.caas.server.security;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.util.List;
import java.util.Map;

import org.junit.jupiter.api.Test;

class AdminApiKeyTest {

    @Test
    void matchesOnlyTheExactKey() {
        var key = AdminApiKey.from(Map.of("admin-api-key", "s3cret"), "secret/caas/server");
        assertThat(key.matches("s3cret")).isTrue();
        assertThat(key.matches("S3cret")).isFalse();
        assertThat(key.matches("s3cre")).isFalse();
        assertThat(key.matches("s3cret ")).isFalse();
    }

    @Test
    void aVaultEntryWithoutTheKeyFailsNamingTheEntry() {
        for (Map<String, String> entry : List.of(Map.<String, String>of(), Map.of("admin-api-key", " "))) {
            assertThatThrownBy(() -> AdminApiKey.from(entry, "secret/caas/server"))
                    .isInstanceOf(IllegalStateException.class)
                    .hasMessageContaining("secret/caas/server").hasMessageContaining("admin-api-key");
        }
    }

    @Test
    void toStringHidesTheKey() {
        assertThat(AdminApiKey.from(Map.of("admin-api-key", "s3cret"), "secret/caas/server").toString())
                .doesNotContain("s3cret");
    }
}
