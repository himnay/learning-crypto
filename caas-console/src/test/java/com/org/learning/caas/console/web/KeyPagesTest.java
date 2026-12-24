package com.org.learning.caas.console.web;

import static org.assertj.core.api.Assertions.assertThat;
import static org.hamcrest.Matchers.allOf;
import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.not;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.flash;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.redirectedUrl;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import java.time.Instant;
import java.util.List;
import java.util.UUID;

import org.junit.jupiter.api.Test;

import com.org.learning.caas.console.client.CaasServerException;
import com.org.learning.caas.console.client.model.KeyView;
import com.org.learning.caas.console.support.ConsolePageTest;
import com.org.learning.caas.console.support.FakeCaasServerClient;

class KeyPagesTest extends ConsolePageTest {

    static final String APP = FakeCaasServerClient.APP_ID.toString();
    static final String KEYS = "/apps/" + APP + "/keys";

    @Test
    void inventoryShowsColumnsRowsAndBadges() throws Exception {
        mvc.perform(get(KEYS)).andExpect(status().isOk()).andExpect(content().string(allOf(
                containsString("Key inventory"), containsString("Request new key"), containsString("Key alias"),
                containsString("Key format"), containsString("Key usage"), containsString("Key profile"),
                containsString("Effective date"), containsString("Expiry date"), containsString("Environment"),
                containsString("Updated at"), containsString("20261209171050847"), containsString("AES 256"),
                containsString("Encrypt, Decrypt"), containsString("09 DEC 2026"), containsString("09 DEC 2028"),
                containsString("Grace → 20261209171050847"), containsString("Rotation due"),
                containsString("aria-sort=\"descending\""))));
    }

    @Test
    void filtersReachTheServer() throws Exception {
        mvc.perform(get(KEYS).param("environment", "PROD").param("status", "GRACE")).andExpect(status().isOk());
        assertThat(caas.calls).contains("listKeys|" + APP + "|PROD|GRACE|null");
    }

    @Test
    void newKeyFormOffersOnlyTheSpecChoices() throws Exception {
        mvc.perform(get(KEYS + "/new")).andExpect(content().string(allOf(
                containsString("JWE-A128KW"), containsString("JWE-A256KW"), not(containsString("CHACHA20")),
                containsString("HMAC-SHA256"), containsString("HMAC-SHA384"), containsString("HMAC-SHA512"),
                containsString("AES256-KW"), containsString("SIT"), containsString("UAT"),
                not(containsString("ECB")))));
    }

    @Test
    void requestNewKeyCreatesAndRedirects() throws Exception {
        mvc.perform(post(KEYS).param("profile", "HMAC-SHA256").param("environment", "SIT").param("validityYears", "1")
                        .param("description", "webhooks"))
                .andExpect(redirectedUrl(KEYS)).andExpect(flash().attribute("message", containsString("created")));
        assertThat(caas.calls).contains("createKey|" + APP + "|HMAC-SHA256|SIT|1|webhooks");
    }

    @Test
    void missingProfileReRendersForm() throws Exception {
        mvc.perform(post(KEYS).param("environment", "SIT").param("validityYears", "1"))
                .andExpect(status().isOk()).andExpect(content().string(containsString("Choose a profile")));
        assertThat(caas.calls).noneMatch(c -> c.startsWith("createKey"));
    }

    @Test
    void serverRefusalOfANewKeyShowsOnTheForm() throws Exception {
        caas.failNext = new CaasServerException(400, "INVALID_REQUEST", "validityYears must be 1 or 2");
        mvc.perform(post(KEYS).param("profile", "JWE-A256KW").param("environment", "DEV").param("validityYears", "3"))
                .andExpect(status().isOk()).andExpect(content().string(containsString("validityYears must be 1 or 2")));
    }

    @Test
    void keyDetailShowsChainDaysAndActions() throws Exception {
        mvc.perform(get(KEYS + "/20250115093011422")).andExpect(content().string(allOf(
                containsString("GRACE"), containsString("href=\"" + KEYS + "/20261209171050847\""),
                containsString("36 days"), containsString("Disable"), not(containsString("Rotate key")))));
    }

    /** An expired key stays expired, whatever the operator does: Disable or Enable would change nothing. */
    @Test
    void anExpiredKeyOffersNoActions() throws Exception {
        Instant expiry = FakeCaasServerClient.NOW.minusSeconds(86_400);
        KeyView expired = new KeyView("20251208120000000", FakeCaasServerClient.APP_ID, "JWE-A256KW", "AES 256",
                List.of("ENCRYPT", "DECRYPT"), "EXPIRED", false, "PROD", null, expiry.minusSeconds(31_536_000), expiry,
                1, null, null, null, expiry, expiry);
        caas.keys.put(expired.alias(), expired);
        mvc.perform(get(KEYS + "/" + expired.alias())).andExpect(content().string(allOf(
                containsString("It refuses every operation, for good"), not(containsString("Rotate key")),
                not(containsString("/disable\"")), not(containsString("/enable\"")))));
    }

    /** The admin key can read every application's keys; a page under one application shows only its own. */
    @Test
    void keyOfAnotherApplicationIsNotShownUnderThisOne() throws Exception {
        UUID other = UUID.fromString("3f2b6c1e-0000-4000-8000-000000000002");
        Instant now = FakeCaasServerClient.NOW;
        KeyView foreign = new KeyView("20261201000000000", other, "JWE-A256KW", "AES 256",
                List.of("ENCRYPT", "DECRYPT"), "ACTIVE", false, "DEV", null, now, now.plusSeconds(86_400), 1,
                null, null, null, now, now);
        caas.keys.put(foreign.alias(), foreign);
        mvc.perform(get(KEYS + "/20261201000000000")).andExpect(status().isNotFound());
        mvc.perform(post(KEYS + "/20261201000000000/disable"))
                .andExpect(redirectedUrl(KEYS + "/20261201000000000"))
                .andExpect(flash().attribute("error", containsString("not a key of this application")));
        assertThat(caas.calls).noneMatch(c -> c.startsWith("disableKey"));
    }

    /** Aliases are 17 digits; anything else from the address bar never reaches the server or a redirect. */
    @Test
    void aliasesThatCannotExistNeverReachTheServer() throws Exception {
        mvc.perform(get(KEYS + "/not-an-alias")).andExpect(status().isNotFound());
        mvc.perform(post(KEYS + "/2026120917105084/disable")).andExpect(status().isNotFound());
        assertThat(caas.calls).isEmpty();
    }

    @Test
    void rotateConfirmationSpellsOutTheConsequence() throws Exception {
        mvc.perform(get(KEYS + "/20261209171050847/rotate")).andExpect(content().string(allOf(
                containsString("A new alias becomes Active"), containsString("decrypts only until 09 DEC 2028"),
                containsString("Re-encrypt"))));
    }

    /** A key in Grace still verifies or unwraps, not decrypts, when that is what its usage does. */
    @Test
    void rotatingAnHmacKeySpellsOutItsOwnConsequence() throws Exception {
        mvc.perform(get(KEYS + "/20260301080000000/rotate")).andExpect(content().string(allOf(
                containsString("verifies only until 01 MAR 2027"), containsString("Re-sign data before then"),
                not(containsString("decrypts")))));
        mvc.perform(post(KEYS + "/20260301080000000/rotate").param("validityYears", "1"))
                .andExpect(flash().attribute("message",
                        containsString("20260301080000000 verifies only until 01 MAR 2027")));
    }

    @Test
    void rotatingRedirectsToTheNewKey() throws Exception {
        mvc.perform(post(KEYS + "/20261209171050847/rotate").param("validityYears", "2"))
                .andExpect(redirectedUrl(KEYS + "/20261209120000002"))
                .andExpect(flash().attribute("message", containsString("09 DEC 2028")));
        assertThat(caas.calls).contains("rotateKey|20261209171050847|2|null");
    }

    @Test
    void rotateFormOffersDaysFromTodayToTheKeysOwnExpiry() throws Exception {
        mvc.perform(get(KEYS + "/20260301080000000/rotate")).andExpect(content().string(allOf(
                containsString("name=\"oldKeyLastDay\""), containsString("value=\"2027-03-01\""),
                containsString("min=\"2026-12-09\""), containsString("max=\"2027-03-01\""))));
    }

    /** The old key works through the whole of the chosen day. */
    @Test
    void rotatingCanEndTheOldKeyEarlier() throws Exception {
        mvc.perform(post(KEYS + "/20260301080000000/rotate").param("validityYears", "1")
                        .param("oldKeyLastDay", "2027-01-31"))
                .andExpect(flash().attribute("message", containsString("verifies only until 31 JAN 2027")));
        assertThat(caas.calls).contains("rotateKey|20260301080000000|1|2027-01-31T23:59:59.999Z");
    }

    /** The form starts on the key's own last day, whose end may be later than its expiry: that keeps the expiry. */
    @Test
    void theKeysOwnLastDayOrNoDayKeepsItsExpiry() throws Exception {
        mvc.perform(post(KEYS + "/20260301080000000/rotate").param("validityYears", "1")
                .param("oldKeyLastDay", "2027-03-01"));
        mvc.perform(post(KEYS + "/20261209171050847/rotate").param("validityYears", "2").param("oldKeyLastDay", ""));
        assertThat(caas.calls).contains("rotateKey|20260301080000000|1|null", "rotateKey|20261209171050847|2|null");
    }

    @Test
    void disableAndEnable() throws Exception {
        mvc.perform(post(KEYS + "/20261209171050847/disable")).andExpect(redirectedUrl(KEYS + "/20261209171050847"));
        mvc.perform(post(KEYS + "/20261209171050847/enable")).andExpect(redirectedUrl(KEYS + "/20261209171050847"));
        assertThat(caas.calls).contains("disableKey|20261209171050847", "enableKey|20261209171050847");
    }

    @Test
    void serverRefusalBecomesAFlashError() throws Exception {
        caas.failNext = new CaasServerException(409, "KEY_EXPIRED", "key 20261209171050847 expired");
        mvc.perform(post(KEYS + "/20261209171050847/rotate").param("validityYears", "2"))
                .andExpect(redirectedUrl(KEYS + "/20261209171050847"))
                .andExpect(flash().attribute("error", containsString("expired")));
    }
}
