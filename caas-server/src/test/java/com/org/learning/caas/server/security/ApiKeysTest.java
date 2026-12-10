package com.org.learning.caas.server.security;

import static org.assertj.core.api.Assertions.assertThat;

import java.time.Instant;
import java.util.UUID;

import org.junit.jupiter.api.Test;

import com.org.learning.caas.server.api.admin.AdminDtos.RegisteredApplicationResponse;
import com.org.learning.caas.server.domain.Application;
import com.org.learning.caas.server.service.RegisteredApplication;

class ApiKeysTest {

    @Test
    void generatesDistinctPrefixedKeys() {
        assertThat(ApiKeys.generate()).matches("caas_[A-Za-z0-9_-]{43}").isNotEqualTo(ApiKeys.generate());
    }

    @Test
    void hashIsSha256Hex() {
        assertThat(ApiKeys.hash("abc")).isEqualTo("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    }

    @Test
    void prefixIsTwelveCharacters() {
        assertThat(ApiKeys.prefix("caas_Ab3dE9xYZ0123")).isEqualTo("caas_Ab3dE9x");
    }

    @Test
    void registrationRecordsNeverPrintTheApiKey() {
        String key = ApiKeys.generate();
        Application app = new Application(UUID.randomUUID(), "a", "t", null, ApiKeys.hash(key), ApiKeys.prefix(key),
                Instant.EPOCH, Instant.EPOCH);
        RegisteredApplication registered = new RegisteredApplication(app, key);
        assertThat(registered.toString()).doesNotContain(key);
        assertThat(RegisteredApplicationResponse.of(registered).toString()).doesNotContain(key);
    }
}
