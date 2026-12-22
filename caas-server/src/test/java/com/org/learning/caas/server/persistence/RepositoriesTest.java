package com.org.learning.caas.server.persistence;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.ThreadLocalRandom;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.dao.DuplicateKeyException;

import com.org.learning.caas.server.domain.Application;
import com.org.learning.caas.server.domain.Environment;
import com.org.learning.caas.server.domain.KeyProfile;
import com.org.learning.caas.server.domain.KeyRecord;
import com.org.learning.caas.server.support.IntegrationTest;
import com.org.learning.caas.server.support.MutableClock;
import com.org.learning.crypto.common.Bytes;
import com.org.learning.crypto.hash.nonkeyed.sha2.Sha2;

class RepositoriesTest extends IntegrationTest {

    @Autowired
    ApplicationRepository applications;

    @Autowired
    CryptoKeyRepository keys;

    static String alias() {
        return "1999" + "%013d".formatted(ThreadLocalRandom.current().nextLong(10_000_000_000_000L));
    }

    static Application app(String name) {
        return new Application(UUID.randomUUID(), name, "team", null, Sha2.SHA_256.hex(Bytes.utf8(name)),
                "caas_abcdefg", MutableClock.START, MutableClock.START);
    }

    static KeyRecord key(String alias, UUID appId, Instant updatedAt) {
        Instant t = MutableClock.START;
        return new KeyRecord(alias, appId, KeyProfile.JWE_A256KW, Environment.DEV, "d", t,
                t.plus(Duration.ofDays(365)), 1, false, null, null, null, Bytes.random(40), "caas-master", t, updatedAt);
    }

    @Test
    void findsApplicationsByIdAndApiKeyHash() {
        Application a = app("a-" + UUID.randomUUID());
        applications.insert(a);
        assertThat(applications.findById(a.id())).contains(a);
        assertThat(applications.findByApiKeyHash(a.apiKeyHash())).contains(a);
    }

    @Test
    void namesAreUniqueIgnoringCase() {
        String n = "Payments-" + UUID.randomUUID();
        applications.insert(app(n));
        assertThatThrownBy(() -> applications.insert(app(n.toLowerCase()))).isInstanceOf(DuplicateKeyException.class);
    }

    @Test
    void keyRoundTripsEveryColumn() {
        Application a = app("k-" + UUID.randomUUID());
        applications.insert(a);
        KeyRecord k = key(alias(), a.id(), MutableClock.START);
        keys.insert(k);
        assertThat(keys.findByAlias(k.alias())).get().usingRecursiveComparison().isEqualTo(k);
    }

    @Test
    void markRotatedSucceedsOnlyOnce() {
        Application a = app("r-" + UUID.randomUUID());
        applications.insert(a);
        KeyRecord k1 = key(alias(), a.id(), MutableClock.START), k2 = key(alias(), a.id(), MutableClock.START),
                k3 = key(alias(), a.id(), MutableClock.START);
        List.of(k1, k2, k3).forEach(keys::insert);
        Instant end = MutableClock.START.plus(Duration.ofDays(30));
        assertThat(keys.markRotated(k1.alias(), k2.alias(), end, MutableClock.START)).isTrue();
        assertThat(keys.markRotated(k1.alias(), k3.alias(), end.plusSeconds(1), MutableClock.START)).isFalse();
        KeyRecord rotated = keys.findByAlias(k1.alias()).orElseThrow();
        assertThat(rotated.rotatedTo()).isEqualTo(k2.alias());
        assertThat(rotated.expiresAt()).isEqualTo(end);
    }

    @Test
    void listsNewestUpdateFirstThenAliasDescending() {
        Application a = app("l-" + UUID.randomUUID());
        applications.insert(a);
        Instant later = MutableClock.START.plus(Duration.ofDays(1));
        long base = Long.parseLong(alias());
        KeyRecord old = key(String.valueOf(base), a.id(), MutableClock.START);
        KeyRecord b = key(String.valueOf(base + 1), a.id(), later), c = key(String.valueOf(base + 2), a.id(), later);
        List.of(old, b, c).forEach(keys::insert);
        assertThat(keys.findByApplication(a.id())).extracting(KeyRecord::alias)
                .containsExactly(c.alias(), b.alias(), old.alias());
    }
}
