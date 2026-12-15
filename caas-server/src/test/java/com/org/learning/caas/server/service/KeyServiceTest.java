package com.org.learning.caas.server.service;

import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.time.Duration;
import java.time.Instant;
import java.util.UUID;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;

import com.org.learning.caas.server.domain.Environment;
import com.org.learning.caas.server.domain.KeyProfile;
import com.org.learning.caas.server.domain.KeyRecord;
import com.org.learning.caas.server.support.IntegrationTest;
import com.org.learning.caas.server.support.MutableClock;
import com.org.learning.crypto.common.Bytes;

class KeyServiceTest extends IntegrationTest {

    @Autowired
    KeyService keyService;

    /** A key the startup migration hasn't moved yet: sending its bytes to Vault would only get a confusing error. */
    @Test
    void refusesAKeyWrappedByAnotherMasterKey() {
        Instant t = MutableClock.START;
        var key = new KeyRecord("20261209120000000", UUID.randomUUID(), KeyProfile.JWE_A256KW, Environment.DEV, null, t,
                t.plus(Duration.ofDays(365)), 1, false, null, null, null, Bytes.random(40), "caas-master", t, t);
        assertThatThrownBy(() -> keyService.material(key)).isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("20261209120000000").hasMessageContaining("caas-master");
    }
}
