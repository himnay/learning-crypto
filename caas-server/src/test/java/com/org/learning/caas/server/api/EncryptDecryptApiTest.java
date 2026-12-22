package com.org.learning.caas.server.api;

import static com.org.learning.caas.server.support.ApiFixtures.json;
import static org.assertj.core.api.Assertions.assertThat;
import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.hasItems;
import static org.hamcrest.Matchers.matchesPattern;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import java.time.Duration;
import java.time.Instant;
import java.util.Arrays;
import java.util.Base64;
import java.util.List;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.test.web.servlet.ResultActions;

import com.jayway.jsonpath.JsonPath;
import com.org.learning.caas.server.domain.CaasJwe;
import com.org.learning.caas.server.domain.JweHeader;
import com.org.learning.caas.server.support.ApiFixtures;
import com.org.learning.caas.server.support.IntegrationTest;

class EncryptDecryptApiTest extends IntegrationTest {

    ResultActions decrypt(ApiFixtures.App app, String token, String aad) throws Exception {
        String body = aad == null
                ? "{'ciphertext':'%s'}".formatted(token)
                : "{'ciphertext':'%s','aad':'%s'}".formatted(token, aad);
        return fixtures.post("/api/v1/crypto/decrypt", app.apiKey(), json(body));
    }

    static String withHeader(CaasJwe jwe, JweHeader header) {
        return new CaasJwe(header.encode(), jwe.encryptedKey(), jwe.iv(), jwe.ciphertext(), jwe.tag()).compact();
    }

    @Test
    void dataKeyTokenIsRefusedByDecrypt() throws Exception {
        var app = fixtures.registerApp();
        String alias = fixtures.createKey(app.id(), "JWE-A256KW", "DEV", 1);
        String dek = withHeader(CaasJwe.parse(fixtures.encrypt(app, alias, "aGVsbG8=")),
                new JweHeader("A256KW", "A256GCM", alias, "caas-dek"));
        decrypt(app, dek, null).andExpect(status().isBadRequest()).andExpect(jsonPath("$.code").value("INVALID_REQUEST"));
    }

    @Test
    void decodeShowsTheFivePartsWithoutAKey() throws Exception {
        var app = fixtures.registerApp();
        String alias = fixtures.createKey(app.id(), "JWE-A256KW", "DEV", 1);
        String token = fixtures.encrypt(app, alias, "aGVsbG8=");
        fixtures.post("/api/v1/crypto/decode", app.apiKey(), json("{'token':'%s'}".formatted(token)))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.decoded[0].alg").value("A256KW"))
                .andExpect(jsonPath("$.decoded[0].enc").value("A256GCM"))
                .andExpect(jsonPath("$.decoded[0].kid").value(alias))
                .andExpect(jsonPath("$.decoded[0].typ").value("caas-ciphertext"))
                .andExpect(jsonPath("$.decoded[1]").value(matchesPattern("hex:[0-9a-f]{80}")))
                .andExpect(jsonPath("$.decoded[2]").value(matchesPattern("hex:[0-9a-f]{24}")))
                .andExpect(jsonPath("$.decoded[3]").value(matchesPattern("hex:[0-9a-f]{10}")))
                .andExpect(jsonPath("$.decoded[4]").value(matchesPattern("hex:[0-9a-f]{32}")));
    }

    @ParameterizedTest
    @ValueSource(strings = {"JWE-A128KW", "JWE-A256KW"})
    void roundTripsEveryEncryptionProfile(String profile) throws Exception {
        var app = fixtures.registerApp();
        String alias = fixtures.createKey(app.id(), profile, "DEV", 1);
        String token = JsonPath.read(fixtures.post("/api/v1/crypto/encrypt", app.apiKey(),
                        json("{'keyAlias':'%s','plaintext':'aGVsbG8=','aad':'Y3R4'}".formatted(alias)))
                .andExpect(status().isOk()).andExpect(jsonPath("$.keyAlias").value(alias))
                .andReturn().getResponse().getContentAsString(), "$.ciphertext");
        assertThat(token.split("\\.", -1)).hasSize(5);
        assertThat(CaasJwe.parse(token).header()).isEqualTo(new JweHeader(
                profile.substring(4), "A256GCM", alias, "caas-ciphertext"));
        decrypt(app, token, "Y3R4").andExpect(status().isOk())
                .andExpect(jsonPath("$.keyAlias").value(alias)).andExpect(jsonPath("$.plaintext").value("aGVsbG8="));
    }

    @Test
    void emptyPlaintextRoundTrips() throws Exception {
        var app = fixtures.registerApp();
        String token = fixtures.encrypt(app, fixtures.createKey(app.id(), "JWE-A256KW", "DEV", 1), "");
        decrypt(app, token, null).andExpect(status().isOk()).andExpect(jsonPath("$.plaintext").value(""));
    }

    @Test
    void wrongAadTamperedPayloadOrEditedHeaderIs422() throws Exception {
        var app = fixtures.registerApp();
        String k1 = fixtures.createKey(app.id(), "JWE-A256KW", "DEV", 1);
        String k2 = fixtures.createKey(app.id(), "JWE-A256KW", "DEV", 1);
        String token = fixtures.encrypt(app, k1, "aGVsbG8=");
        CaasJwe jwe = CaasJwe.parse(token);
        String relabelled = withHeader(jwe, new JweHeader("A256KW", "A256GCM", k2, "caas-ciphertext"));
        String wrongAlg = withHeader(jwe, new JweHeader("A128KW", "A256GCM", k1, "caas-ciphertext"));
        for (ResultActions r : List.of(decrypt(app, token, "b3RoZXI="), decrypt(app, ApiFixtures.tamper(token), null),
                decrypt(app, relabelled, null), decrypt(app, wrongAlg, null))) {
            r.andExpect(status().isUnprocessableEntity()).andExpect(jsonPath("$.code").value("DECRYPTION_FAILED"));
        }
    }

    @Test
    void anotherApplicationsKeyIs404() throws Exception {
        var owner = fixtures.registerApp();
        var other = fixtures.registerApp();
        String alias = fixtures.createKey(owner.id(), "JWE-A256KW", "DEV", 1);
        String token = fixtures.encrypt(owner, alias, "aGVsbG8=");
        fixtures.post("/api/v1/crypto/encrypt", other.apiKey(),
                        json("{'keyAlias':'%s','plaintext':'aGVsbG8='}".formatted(alias)))
                .andExpect(status().isNotFound()).andExpect(jsonPath("$.code").value("KEY_NOT_FOUND"));
        decrypt(other, token, null).andExpect(status().isNotFound());
        fixtures.get("/api/v1/keys/" + alias, other.apiKey()).andExpect(status().isNotFound());
    }

    @Test
    void anotherApplicationsExpiredKeyLooksExactlyLikeAnUnknownOne() throws Exception {
        var owner = fixtures.registerApp();
        var other = fixtures.registerApp();
        String alias = fixtures.createKey(owner.id(), "JWE-A256KW", "DEV", 1);
        String token = fixtures.encrypt(owner, alias, "aGVsbG8=");
        fixtures.post("/api/v1/admin/keys/" + alias + "/disable", ADMIN_KEY, "{}");
        clock.advance(Duration.ofDays(400));
        String foreign = decrypt(other, token, null).andExpect(status().isNotFound())
                .andReturn().getResponse().getContentAsString();
        String unknownKid = withHeader(CaasJwe.parse(token), new JweHeader("A256KW", "A256GCM", "19990101000000000",
                "caas-ciphertext"));
        String unknown = decrypt(other, unknownKid, null).andExpect(status().isNotFound())
                .andReturn().getResponse().getContentAsString();
        assertThat(foreign.replace(alias, "<kid>")).isEqualTo(unknown.replace("19990101000000000", "<kid>"));
    }

    @Test
    void hmacKeyCannotEncrypt() throws Exception {
        var app = fixtures.registerApp();
        String alias = fixtures.createKey(app.id(), "HMAC-SHA256", "DEV", 1);
        fixtures.post("/api/v1/crypto/encrypt", app.apiKey(),
                        json("{'keyAlias':'%s','plaintext':'aGVsbG8='}".formatted(alias)))
                .andExpect(status().isBadRequest()).andExpect(jsonPath("$.code").value("WRONG_KEY_USAGE"));
    }

    @Test
    void graceKeyDecryptsButRefusesToEncryptNamingTheNewAlias() throws Exception {
        var app = fixtures.registerApp();
        String old = fixtures.createKey(app.id(), "JWE-A256KW", "PROD", 2);
        String token = fixtures.encrypt(app, old, "aGVsbG8=");
        String fresh = fixtures.rotate(old);
        decrypt(app, token, null).andExpect(status().isOk()).andExpect(jsonPath("$.plaintext").value("aGVsbG8="));
        fixtures.post("/api/v1/crypto/encrypt", app.apiKey(),
                        json("{'keyAlias':'%s','plaintext':'aGVsbG8='}".formatted(old)))
                .andExpect(status().isConflict())
                .andExpect(jsonPath("$.code").value("KEY_ROTATED"))
                .andExpect(jsonPath("$.replacementAlias").value(fresh));
        fixtures.get("/api/v1/keys/" + old, app.apiKey()).andExpect(jsonPath("$.rotatedTo").value(fresh));
        fixtures.get("/api/v1/keys", app.apiKey()).andExpect(jsonPath("$[*].alias", hasItems(old, fresh)));
    }

    @Test
    void graceEndsAtTheOldKeysExpiry() throws Exception {
        var app = fixtures.registerApp();
        String old = fixtures.createKey(app.id(), "JWE-A256KW", "PROD", 1);
        String token = fixtures.encrypt(app, old, "aGVsbG8=");
        clock.advance(Duration.ofDays(100));
        String fresh = fixtures.rotate(old);
        clock.set(Instant.parse("2027-12-09T12:00:00Z"));
        decrypt(app, token, null).andExpect(status().isConflict()).andExpect(jsonPath("$.code").value("KEY_EXPIRED"));
        fixtures.encrypt(app, fresh, "aGVsbG8=");
    }

    @Test
    void graceEndsEarlyWhenTheRotationAsksForIt() throws Exception {
        var app = fixtures.registerApp();
        String old = fixtures.createKey(app.id(), "JWE-A256KW", "PROD", 2);
        String token = fixtures.encrypt(app, old, "aGVsbG8=");
        Instant end = Instant.parse("2027-03-31T00:00:00Z");
        fixtures.rotate(old, end);
        clock.set(end.minusMillis(1));
        decrypt(app, token, null).andExpect(status().isOk());
        clock.set(end);
        decrypt(app, token, null).andExpect(status().isConflict()).andExpect(jsonPath("$.code").value("KEY_EXPIRED"));
    }

    @Test
    void disabledKeyRefusesEncryptAndDecrypt() throws Exception {
        var app = fixtures.registerApp();
        String alias = fixtures.createKey(app.id(), "JWE-A256KW", "DEV", 1);
        String token = fixtures.encrypt(app, alias, "aGVsbG8=");
        fixtures.post("/api/v1/admin/keys/" + alias + "/disable", ADMIN_KEY, "{}");
        decrypt(app, token, null).andExpect(jsonPath("$.code").value("KEY_DISABLED"));
        fixtures.post("/api/v1/crypto/encrypt", app.apiKey(), json("{'keyAlias':'%s','plaintext':''}".formatted(alias)))
                .andExpect(jsonPath("$.code").value("KEY_DISABLED"));
    }

    @Test
    void reencryptFollowsTheChainToItsActiveEnd() throws Exception {
        var app = fixtures.registerApp();
        String a = fixtures.createKey(app.id(), "JWE-A256KW", "PROD", 2);
        String token = fixtures.encrypt(app, a, "aGVsbG8=");
        String c = fixtures.rotate(fixtures.rotate(a));
        String moved = JsonPath.read(fixtures.post("/api/v1/crypto/reencrypt", app.apiKey(),
                        json("{'ciphertext':'%s'}".formatted(token)))
                .andExpect(jsonPath("$.keyAlias").value(c)).andReturn().getResponse().getContentAsString(), "$.ciphertext");
        decrypt(app, moved, null).andExpect(jsonPath("$.plaintext").value("aGVsbG8="));
    }

    @Test
    void reencryptToAnExplicitTargetChecksUsageAndOwnership() throws Exception {
        var app = fixtures.registerApp();
        var other = fixtures.registerApp();
        String token = fixtures.encrypt(app, fixtures.createKey(app.id(), "JWE-A256KW", "DEV", 1), "aGVsbG8=");
        String aes128 = fixtures.createKey(app.id(), "JWE-A128KW", "DEV", 1);
        String hmac = fixtures.createKey(app.id(), "HMAC-SHA256", "DEV", 1);
        String foreign = fixtures.createKey(other.id(), "JWE-A256KW", "DEV", 1);
        String body = "{'ciphertext':'%s','targetKeyAlias':'%s'}";
        fixtures.post("/api/v1/crypto/reencrypt", app.apiKey(), json(body.formatted(token, aes128)))
                .andExpect(jsonPath("$.keyAlias").value(aes128));
        fixtures.post("/api/v1/crypto/reencrypt", app.apiKey(), json(body.formatted(token, hmac)))
                .andExpect(jsonPath("$.code").value("WRONG_KEY_USAGE"));
        fixtures.post("/api/v1/crypto/reencrypt", app.apiKey(), json(body.formatted(token, foreign)))
                .andExpect(status().isNotFound());
    }

    @Test
    void invalidBase64NamesTheField() throws Exception {
        var app = fixtures.registerApp();
        String alias = fixtures.createKey(app.id(), "JWE-A256KW", "DEV", 1);
        fixtures.post("/api/v1/crypto/encrypt", app.apiKey(),
                        json("{'keyAlias':'%s','plaintext':'not base64!'}".formatted(alias)))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.code").value("INVALID_REQUEST"))
                .andExpect(jsonPath("$.detail", containsString("plaintext")));
    }

    @Test
    void payloadsAreCappedAtOneMebibyte() throws Exception {
        var app = fixtures.registerApp();
        String alias = fixtures.createKey(app.id(), "JWE-A256KW", "DEV", 1);
        String body = "{'keyAlias':'%s','plaintext':'%s'}";
        fixtures.post("/api/v1/crypto/encrypt", app.apiKey(), json(body.formatted(alias,
                Base64.getEncoder().encodeToString(new byte[1_048_576])))).andExpect(status().isOk());
        fixtures.post("/api/v1/crypto/encrypt", app.apiKey(), json(body.formatted(alias,
                Base64.getEncoder().encodeToString(new byte[1_048_577])))).andExpect(status().isBadRequest());
    }

    @Test
    void malformedTokenIs400() throws Exception {
        decrypt(fixtures.registerApp(), "vault:v1:abc", null)
                .andExpect(status().isBadRequest()).andExpect(jsonPath("$.code").value("INVALID_REQUEST"));
    }

    @Test
    void cryptoApiNeedsAnApplicationKey() throws Exception {
        for (String key : Arrays.asList(null, ADMIN_KEY)) {
            fixtures.post("/api/v1/crypto/encrypt", key, json("{'keyAlias':'19990000000000001','plaintext':''}"))
                    .andExpect(status().isUnauthorized()).andExpect(jsonPath("$.code").value("UNAUTHORIZED"));
        }
    }
}
