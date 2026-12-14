package com.org.learning.caas.server.dev;

import static com.org.learning.caas.server.support.ApiFixtures.json;
import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.util.List;
import java.util.Map;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.DefaultApplicationArguments;
import org.springframework.test.context.ActiveProfiles;

import com.jayway.jsonpath.JsonPath;
import com.org.learning.caas.server.support.ApiFixtures.App;
import com.org.learning.caas.server.support.IntegrationTest;
import com.org.learning.caas.server.support.MutableClock;

/**
 * The dev profile's demo data. The profile gives this class a Spring context of its own, and so a Postgres
 * container of its own that starts empty, which is when the demo data is created.
 */
@ActiveProfiles("dev")
class DemoDataTest extends IntegrationTest {

    private static final DateTimeFormatter ALIAS = DateTimeFormatter.ofPattern("uuuuMMddHHmmssSSS")
            .withZone(ZoneOffset.UTC);

    @Autowired
    DemoData demoData;

    @Test
    void anEmptyDatabaseGetsTwoApplicationsAndElevenKeys() throws Exception {
        List<Map<String, Object>> payments = keysOf("trading-partner");
        assertThat(payments).extracting(key -> key.get("profile")).containsExactlyInAnyOrder(
                "JWE-A256KW", "JWE-A256KW", "JWE-A256KW", "JWE-A256KW", "JWE-A128KW", "JWE-A128KW",
                "HMAC-SHA256", "HMAC-SHA512", "AES256-KW");
        assertThat(payments).extracting(key -> key.get("environment")).contains("DEV", "SIT", "UAT", "PROD");
        assertThat(payments).extracting(key -> key.get("validityYears")).contains(1, 2);
        assertThat(payments).extracting(key -> key.get("status")).containsExactlyInAnyOrder(
                "ACTIVE", "ACTIVE", "ACTIVE", "ACTIVE", "ACTIVE", "ACTIVE", "ACTIVE", "GRACE", "DISABLED");
        Map<String, Object> grace = payments.stream().filter(key -> "GRACE".equals(key.get("status"))).findFirst()
                .orElseThrow();
        assertThat(payments).extracting(key -> key.get("alias")).contains(grace.get("rotatedTo"));
        assertThat(keysOf("demo-orders")).extracting(key -> key.get("status")).containsExactly("ACTIVE", "ACTIVE");
    }

    /** Each alias is its key's creation time, so a backdated key gets an alias from its own date. */
    @Test
    void keysAreSpreadOverTheLastSixWeeksWithAliasesFromTheirDates() throws Exception {
        List<Map<String, Object>> payments = keysOf("trading-partner");
        Instant sixWeeksAgo = MutableClock.START.minus(Duration.ofDays(42));
        for (Map<String, Object> key : payments) {
            Instant effective = Instant.parse((String) key.get("effectiveAt"));
            assertThat(effective).isBetween(sixWeeksAgo, MutableClock.START);
            assertThat(key.get("alias")).isEqualTo(ALIAS.format(effective));
        }
        assertThat(payments).extracting(key -> ((String) key.get("effectiveAt")).substring(0, 10))
                .doesNotHaveDuplicates();
        assertThat(payments).extracting(key -> Instant.parse((String) key.get("effectiveAt")))
                .anyMatch(effective -> effective.isBefore(MutableClock.START.minus(Duration.ofDays(35))));
    }

    @Test
    void theDemoApiKeyEncryptsAndDecryptsWithTheDemoKeys() throws Exception {
        App payments = new App(null, DemoData.DEMO_API_KEY);
        String alias = keysOf("trading-partner").stream()
                .filter(key -> "ACTIVE".equals(key.get("status")) && "JWE-A256KW".equals(key.get("profile")))
                .map(key -> (String) key.get("alias")).findFirst().orElseThrow();
        String token = fixtures.encrypt(payments, alias, "aGVsbG8=");
        fixtures.post("/api/v1/crypto/decrypt", DemoData.DEMO_API_KEY, json("{'ciphertext':'%s'}".formatted(token)))
                .andExpect(status().isOk()).andExpect(jsonPath("$.plaintext").value("aGVsbG8="));
    }

    @Test
    void runningAgainAddsNothing() {
        long applications = count("application");
        long keys = count("crypto_key");
        demoData.run(new DefaultApplicationArguments());
        assertThat(count("application")).isEqualTo(applications).isEqualTo(2);
        assertThat(count("crypto_key")).isEqualTo(keys).isEqualTo(11);
    }

    private List<Map<String, Object>> keysOf(String appName) throws Exception {
        String apps = fixtures.get("/api/v1/admin/apps", ADMIN_KEY).andExpect(status().isOk())
                .andReturn().getResponse().getContentAsString();
        List<String> ids = JsonPath.read(apps, "$[?(@.name == '" + appName + "')].id");
        assertThat(ids).hasSize(1);
        String keys = fixtures.get("/api/v1/admin/apps/" + ids.get(0) + "/keys", ADMIN_KEY)
                .andExpect(status().isOk()).andReturn().getResponse().getContentAsString();
        return JsonPath.read(keys, "$");
    }

    private long count(String table) {
        return jdbc.sql("select count(*) from " + table).query(Long.class).single();
    }
}
