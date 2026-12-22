package com.org.learning.caas.server.api;

import static com.org.learning.caas.server.support.ApiFixtures.json;
import static org.assertj.core.api.Assertions.assertThat;
import static org.hamcrest.Matchers.contains;
import static org.hamcrest.Matchers.hasSize;
import static org.hamcrest.Matchers.matchesPattern;
import static org.hamcrest.Matchers.not;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import java.time.Duration;
import java.time.Instant;
import java.time.LocalDateTime;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.util.Base64;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.Callable;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;

import com.org.learning.caas.server.domain.AliasGenerator;
import com.org.learning.caas.server.domain.Environment;
import com.org.learning.caas.server.domain.KeyProfile;
import com.org.learning.caas.server.domain.KeyRecord;
import com.org.learning.caas.server.keystore.MasterKey;
import com.org.learning.caas.server.persistence.CryptoKeyRepository;
import com.org.learning.caas.server.support.IntegrationTest;
import com.org.learning.caas.server.support.MutableClock;
import com.org.learning.crypto.common.Bytes;

class AdminKeyApiTest extends IntegrationTest {

    static final DateTimeFormatter ALIAS = DateTimeFormatter.ofPattern("uuuuMMddHHmmssSSS");

    @Autowired
    AliasGenerator aliasGenerator;

    @Autowired
    CryptoKeyRepository keyRepository;

    @Autowired
    MasterKey masterKey;

    String keys(UUID app) {
        return "/api/v1/admin/apps/" + app + "/keys";
    }

    @Test
    void createReturnsTheInventoryFields() throws Exception {
        var app = fixtures.registerApp();
        fixtures.post(keys(app.id()), ADMIN_KEY,
                        json("{'profile':'JWE-A256KW','environment':'PROD','validityYears':2,'description':'pii'}"))
                .andExpect(status().isCreated())
                .andExpect(jsonPath("$.alias").value(matchesPattern("\\d{17}")))
                .andExpect(jsonPath("$.applicationId").value(app.id().toString()))
                .andExpect(jsonPath("$.profile").value("JWE-A256KW"))
                .andExpect(jsonPath("$.format").value("AES 256"))
                .andExpect(jsonPath("$.usage", contains("ENCRYPT", "DECRYPT")))
                .andExpect(jsonPath("$.status").value("ACTIVE"))
                .andExpect(jsonPath("$.rotationDue").value(false))
                .andExpect(jsonPath("$.environment").value("PROD"))
                .andExpect(jsonPath("$.effectiveAt").value("2026-12-09T12:00:00Z"))
                .andExpect(jsonPath("$.expiresAt").value("2028-12-09T12:00:00Z"))
                .andExpect(jsonPath("$.validityYears").value(2));
    }

    @Test
    void responsesNeverContainKeyMaterial() throws Exception {
        var app = fixtures.registerApp();
        String alias = fixtures.createKey(app.id(), "HMAC-SHA256", "DEV", 1);
        byte[] wrapped = jdbc.sql("select wrapped_material from crypto_key where alias = ?").param(alias)
                .query(byte[].class).single();
        byte[] material = masterKey.unwrap(wrapped);
        String body = fixtures.get("/api/v1/admin/keys/" + alias, ADMIN_KEY).andReturn().getResponse().getContentAsString();
        assertThat(body).doesNotContain(Base64.getEncoder().encodeToString(wrapped)).doesNotContain(Bytes.hex(wrapped))
                .doesNotContain(Base64.getEncoder().encodeToString(material)).doesNotContain(Bytes.hex(material))
                .doesNotContain(Base64.getUrlEncoder().withoutPadding().encodeToString(material))
                .doesNotContain("wrappedMaterial").doesNotContain("masterKeyAlias");
    }

    @Test
    void rejectsUnknownProfileEnvironmentAndValidity() throws Exception {
        var app = fixtures.registerApp();
        for (String body : List.of("{'profile':'AES-ECB','environment':'DEV','validityYears':1}",
                "{'profile':'JWE-A256KW','environment':'QA','validityYears':1}",
                "{'profile':'JWE-A256KW','environment':'DEV','validityYears':3}",
                "{'profile':'JWE-A256KW','environment':'DEV'}")) {
            fixtures.post(keys(app.id()), ADMIN_KEY, json(body))
                    .andExpect(status().isBadRequest()).andExpect(jsonPath("$.code").value("INVALID_REQUEST"));
        }
    }

    @Test
    void keysOfAnUnknownApplicationAre404() throws Exception {
        fixtures.post(keys(UUID.randomUUID()), ADMIN_KEY,
                        json("{'profile':'JWE-A256KW','environment':'DEV','validityYears':1}"))
                .andExpect(status().isNotFound()).andExpect(jsonPath("$.code").value("APPLICATION_NOT_FOUND"));
        fixtures.get(keys(UUID.randomUUID()), ADMIN_KEY)
                .andExpect(status().isNotFound()).andExpect(jsonPath("$.code").value("APPLICATION_NOT_FOUND"));
    }

    @Test
    void listFiltersAndSortsNewestFirst() throws Exception {
        var app = fixtures.registerApp();
        String devAes = fixtures.createKey(app.id(), "JWE-A256KW", "DEV", 2);
        String prodHmac = fixtures.createKey(app.id(), "HMAC-SHA256", "PROD", 2);
        String prodAes = fixtures.createKey(app.id(), "JWE-A256KW", "PROD", 2);
        fixtures.get(keys(app.id()), ADMIN_KEY).andExpect(jsonPath("$[*].alias", contains(prodAes, prodHmac, devAes)));
        fixtures.get(keys(app.id()) + "?environment=PROD", ADMIN_KEY)
                .andExpect(jsonPath("$[*].alias", contains(prodAes, prodHmac)));
        fixtures.get(keys(app.id()) + "?profile=HMAC-SHA256", ADMIN_KEY)
                .andExpect(jsonPath("$[*].alias", contains(prodHmac)));
        fixtures.get(keys(app.id()) + "?status=GRACE", ADMIN_KEY).andExpect(jsonPath("$", hasSize(0)));
        fixtures.get(keys(app.id()) + "?status=SLEEPING", ADMIN_KEY)
                .andExpect(status().isBadRequest()).andExpect(jsonPath("$.code").value("INVALID_REQUEST"));
    }

    @Test
    void rotateCreatesANewAliasAndLeavesTheOldInGraceUntilItsOwnExpiry() throws Exception {
        var app = fixtures.registerApp();
        String old = fixtures.createKey(app.id(), "JWE-A256KW", "PROD", 2);
        clock.advance(Duration.ofDays(400));
        fixtures.post("/api/v1/admin/keys/" + old + "/rotate", ADMIN_KEY, json("{'validityYears':1}"))
                .andExpect(status().isCreated())
                .andExpect(jsonPath("$.alias").value(not(old)))
                .andExpect(jsonPath("$.status").value("ACTIVE"))
                .andExpect(jsonPath("$.profile").value("JWE-A256KW"))
                .andExpect(jsonPath("$.environment").value("PROD"))
                .andExpect(jsonPath("$.rotatedFrom").value(old))
                .andExpect(jsonPath("$.effectiveAt").value("2028-01-13T12:00:00Z"))
                .andExpect(jsonPath("$.expiresAt").value("2029-01-13T12:00:00Z"));
        fixtures.get("/api/v1/admin/keys/" + old, ADMIN_KEY)
                .andExpect(jsonPath("$.status").value("GRACE"))
                .andExpect(jsonPath("$.rotatedTo").value(matchesPattern("\\d{17}")))
                .andExpect(jsonPath("$.expiresAt").value("2028-12-09T12:00:00Z"));
    }

    @Test
    void rotateWithoutABodyKeepsTheOldValidity() throws Exception {
        var app = fixtures.registerApp();
        String old = fixtures.createKey(app.id(), "HMAC-SHA512", "UAT", 1);
        mvc.perform(post("/api/v1/admin/keys/" + old + "/rotate").header("X-API-Key", ADMIN_KEY))
                .andExpect(status().isCreated())
                .andExpect(jsonPath("$.expiresAt").value("2027-12-09T12:00:00Z"));
    }

    @Test
    void rotateCanBringTheOldKeysExpiryForward() throws Exception {
        var app = fixtures.registerApp();
        String old = fixtures.createKey(app.id(), "HMAC-SHA256", "PROD", 2);
        String fresh = fixtures.rotate(old, Instant.parse("2027-03-31T00:00:00Z"));
        fixtures.get("/api/v1/admin/keys/" + old, ADMIN_KEY)
                .andExpect(jsonPath("$.status").value("GRACE"))
                .andExpect(jsonPath("$.expiresAt").value("2027-03-31T00:00:00Z"));
        fixtures.get("/api/v1/admin/keys/" + fresh, ADMIN_KEY)
                .andExpect(jsonPath("$.expiresAt").value("2028-12-09T12:00:00Z"));
    }

    /** The clock stands at 2026-12-09T12:00Z, and the key expires two years later. */
    @Test
    void rotateRefusesAnOldKeyExpiryThatIsPastOrLaterThanItsOwn() throws Exception {
        var app = fixtures.registerApp();
        String old = fixtures.createKey(app.id(), "HMAC-SHA256", "PROD", 2);
        for (String end : List.of("2026-12-09T12:00:00Z", "2028-12-09T12:00:00.001Z", "next week")) {
            fixtures.post("/api/v1/admin/keys/" + old + "/rotate", ADMIN_KEY, json("{'oldKeyExpiresAt':'%s'}".formatted(end)))
                    .andExpect(status().isBadRequest()).andExpect(jsonPath("$.code").value("INVALID_REQUEST"));
        }
        fixtures.get("/api/v1/admin/keys/" + old, ADMIN_KEY)
                .andExpect(jsonPath("$.status").value("ACTIVE"))
                .andExpect(jsonPath("$.expiresAt").value("2028-12-09T12:00:00Z"));
        fixtures.rotate(old, Instant.parse("2028-12-09T12:00:00Z"));
    }

    @Test
    void onlyActiveKeysRotate() throws Exception {
        var app = fixtures.registerApp();
        String rotated = fixtures.createKey(app.id(), "JWE-A256KW", "DEV", 2);
        fixtures.rotate(rotated);
        fixtures.post("/api/v1/admin/keys/" + rotated + "/rotate", ADMIN_KEY, "{}")
                .andExpect(status().isConflict()).andExpect(jsonPath("$.code").value("CONFLICT"));
        String disabled = fixtures.createKey(app.id(), "JWE-A256KW", "DEV", 2);
        fixtures.post("/api/v1/admin/keys/" + disabled + "/disable", ADMIN_KEY, "{}");
        fixtures.post("/api/v1/admin/keys/" + disabled + "/rotate", ADMIN_KEY, "{}")
                .andExpect(jsonPath("$.code").value("KEY_DISABLED"));
        String expiring = fixtures.createKey(app.id(), "JWE-A256KW", "DEV", 1);
        clock.advance(Duration.ofDays(366));
        fixtures.post("/api/v1/admin/keys/" + expiring + "/rotate", ADMIN_KEY, "{}")
                .andExpect(jsonPath("$.code").value("KEY_EXPIRED"));
    }

    @Test
    void concurrentRotationsHaveExactlyOneWinner() throws Exception {
        var app = fixtures.registerApp();
        String alias = fixtures.createKey(app.id(), "JWE-A256KW", "DEV", 2);
        CountDownLatch start = new CountDownLatch(1);
        Callable<Integer> rotate = () -> {
            start.await();
            return fixtures.post("/api/v1/admin/keys/" + alias + "/rotate", ADMIN_KEY, "{}")
                    .andReturn().getResponse().getStatus();
        };
        ExecutorService pool = Executors.newFixedThreadPool(2);
        Future<Integer> a = pool.submit(rotate), b = pool.submit(rotate);
        start.countDown();
        assertThat(List.of(a.get(), b.get())).containsExactlyInAnyOrder(201, 409);
        assertThat(jdbc.sql("select count(*) from crypto_key where rotated_from = ?").param(alias)
                .query(Long.class).single()).isEqualTo(1L);
        pool.shutdown();
    }

    @Test
    void aliasCollisionBumpsAndRetries() throws Exception {
        var app = fixtures.registerApp();
        Instant peeked = peekAlias();
        String taken = ALIAS.format(peeked.plusMillis(1).atOffset(ZoneOffset.UTC));
        insertSquatter(taken, app.id());
        assertThat(fixtures.createKey(app.id(), "JWE-A256KW", "DEV", 1))
                .isEqualTo(ALIAS.format(peeked.plusMillis(2).atOffset(ZoneOffset.UTC)));
        assertThat(keyRepository.findByAlias(taken).orElseThrow().description()).isEqualTo("squatter");
    }

    @Test
    void rotationRetriesInAFreshTransactionAfterAnAliasCollision() throws Exception {
        var app = fixtures.registerApp();
        String old = fixtures.createKey(app.id(), "JWE-A256KW", "DEV", 1);
        Instant peeked = peekAlias();
        insertSquatter(ALIAS.format(peeked.plusMillis(1).atOffset(ZoneOffset.UTC)), app.id());
        String fresh = fixtures.rotate(old);
        assertThat(fresh).isEqualTo(ALIAS.format(peeked.plusMillis(2).atOffset(ZoneOffset.UTC)));
        assertThat(keyRepository.findByAlias(old).orElseThrow().rotatedTo()).isEqualTo(fresh);
    }

    @Test
    void disableEnableAndExpiryWins() throws Exception {
        var app = fixtures.registerApp();
        String alias = fixtures.createKey(app.id(), "JWE-A128KW", "SIT", 1);
        clock.advance(Duration.ofDays(1));
        fixtures.post("/api/v1/admin/keys/" + alias + "/disable", ADMIN_KEY, "{}")
                .andExpect(jsonPath("$.status").value("DISABLED"))
                .andExpect(jsonPath("$.updatedAt").value("2026-12-10T12:00:00Z"));
        fixtures.post("/api/v1/admin/keys/" + alias + "/enable", ADMIN_KEY, "{}")
                .andExpect(jsonPath("$.status").value("ACTIVE"));
        fixtures.post("/api/v1/admin/keys/" + alias + "/disable", ADMIN_KEY, "{}");
        clock.advance(Duration.ofDays(366));
        fixtures.post("/api/v1/admin/keys/" + alias + "/enable", ADMIN_KEY, "{}")
                .andExpect(jsonPath("$.status").value("EXPIRED"));
    }

    @Test
    void applicationCountsKeysByStatus() throws Exception {
        var app = fixtures.registerApp();
        String a = fixtures.createKey(app.id(), "JWE-A256KW", "DEV", 2);
        String b = fixtures.createKey(app.id(), "JWE-A256KW", "DEV", 2);
        fixtures.createKey(app.id(), "JWE-A256KW", "DEV", 1);
        fixtures.rotate(a);
        fixtures.post("/api/v1/admin/keys/" + b + "/disable", ADMIN_KEY, "{}");
        clock.advance(Duration.ofDays(300));
        fixtures.get("/api/v1/admin/apps/" + app.id(), ADMIN_KEY)
                .andExpect(jsonPath("$.keyCounts.active").value(2))
                .andExpect(jsonPath("$.keyCounts.grace").value(1))
                .andExpect(jsonPath("$.keyCounts.disabled").value(1))
                .andExpect(jsonPath("$.keyCounts.expired").value(0))
                .andExpect(jsonPath("$.keyCounts.rotationDue").value(1));
    }

    @Test
    void unknownKeyIs404() throws Exception {
        fixtures.get("/api/v1/admin/keys/19990101000000000", ADMIN_KEY)
                .andExpect(status().isNotFound()).andExpect(jsonPath("$.code").value("KEY_NOT_FOUND"));
    }

    /** Takes one alias from the shared generator; the service's next alias is then exactly one millisecond later. */
    private Instant peekAlias() {
        return LocalDateTime.parse(aliasGenerator.next(), ALIAS).toInstant(ZoneOffset.UTC);
    }

    /** A row another server instance might have written with the alias this one is about to generate. */
    private void insertSquatter(String alias, UUID appId) {
        Instant t = MutableClock.START;
        keyRepository.insert(new KeyRecord(alias, appId, KeyProfile.JWE_A256KW, Environment.DEV, "squatter", t,
                t.plus(Duration.ofDays(365)), 1, false, null, null, null, new byte[40], "caas-master", t, t));
    }
}
