package com.org.learning.caas.server.api;

import static com.org.learning.caas.server.support.ApiFixtures.json;
import static org.assertj.core.api.Assertions.assertThat;
import static org.hamcrest.Matchers.hasItem;
import static org.hamcrest.Matchers.matchesPattern;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import java.net.URI;
import java.util.Arrays;
import java.util.UUID;

import org.junit.jupiter.api.Test;
import org.springframework.http.MediaType;

import com.jayway.jsonpath.JsonPath;
import com.org.learning.caas.server.security.ApiKeyInterceptor;
import com.org.learning.caas.server.support.IntegrationTest;
import com.org.learning.crypto.common.Bytes;
import com.org.learning.crypto.hash.nonkeyed.sha2.Sha2;

class AdminApplicationApiTest extends IntegrationTest {

    @Test
    void registerReturnsTheApiKeyOnce() throws Exception {
        String name = "payments-" + UUID.randomUUID();
        String body = fixtures.post("/api/v1/admin/apps", ADMIN_KEY,
                        json("{'name':'%s','owner':'team-payments','description':'card payments'}".formatted(name)))
                .andExpect(status().isCreated())
                .andExpect(jsonPath("$.name").value(name))
                .andExpect(jsonPath("$.apiKey").value(matchesPattern("caas_[A-Za-z0-9_-]{43}")))
                .andExpect(jsonPath("$.apiKeyPrefix").value(matchesPattern("caas_[A-Za-z0-9_-]{7}")))
                .andReturn().getResponse().getContentAsString();
        String id = JsonPath.read(body, "$.id");
        fixtures.get("/api/v1/admin/apps/" + id, ADMIN_KEY)
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.apiKey").doesNotExist())
                .andExpect(jsonPath("$.keyCounts.active").value(0));
        fixtures.get("/api/v1/admin/apps", ADMIN_KEY).andExpect(jsonPath("$[*].id", hasItem(id)));
    }

    @Test
    void storesOnlyTheSha256OfTheApiKey() throws Exception {
        var app = fixtures.registerApp();
        assertThat(jdbc.sql("select api_key_hash from application where id = ?").param(app.id())
                .query(String.class).single()).isEqualTo(Sha2.SHA_256.hex(Bytes.utf8(app.apiKey())));
        assertThat(jdbc.sql("select count(*) from application where api_key_hash = ? or api_key_prefix = ?")
                .params(app.apiKey(), app.apiKey()).query(Long.class).single()).isZero();
    }

    @Test
    void namesAreUniqueIgnoringCaseAndSurroundingSpaces() throws Exception {
        String name = "Billing-" + UUID.randomUUID();
        fixtures.post("/api/v1/admin/apps", ADMIN_KEY, json("{'name':'%s','owner':'t'}".formatted(name)))
                .andExpect(status().isCreated());
        fixtures.post("/api/v1/admin/apps", ADMIN_KEY, json("{'name':'  %s ','owner':'t'}".formatted(name.toLowerCase())))
                .andExpect(status().isConflict())
                .andExpect(content().contentTypeCompatibleWith(MediaType.APPLICATION_PROBLEM_JSON))
                .andExpect(jsonPath("$.code").value("CONFLICT"));
    }

    @Test
    void blankNameIsInvalid() throws Exception {
        fixtures.post("/api/v1/admin/apps", ADMIN_KEY, json("{'name':'  ','owner':'t'}"))
                .andExpect(status().isBadRequest()).andExpect(jsonPath("$.code").value("INVALID_REQUEST"));
    }

    @Test
    void unknownApplicationIs404() throws Exception {
        fixtures.get("/api/v1/admin/apps/" + UUID.randomUUID(), ADMIN_KEY)
                .andExpect(status().isNotFound()).andExpect(jsonPath("$.code").value("APPLICATION_NOT_FOUND"));
    }

    @Test
    void adminApiNeedsTheAdminKey() throws Exception {
        var app = fixtures.registerApp();
        for (String key : Arrays.asList(null, "wrong", app.apiKey())) {
            fixtures.get("/api/v1/admin/apps", key)
                    .andExpect(status().isUnauthorized()).andExpect(jsonPath("$.code").value("UNAUTHORIZED"));
        }
    }

    @Test
    void encodedAdminPathStillNeedsTheAdminKey() throws Exception {
        var app = fixtures.registerApp();
        URI encoded = URI.create("/api/v1/%61dmin/apps");
        mvc.perform(get(encoded).header(ApiKeyInterceptor.HEADER, app.apiKey()))
                .andExpect(status().isUnauthorized()).andExpect(jsonPath("$.code").value("UNAUTHORIZED"));
        // the encoded path really does reach the admin controller
        mvc.perform(get(encoded).header(ApiKeyInterceptor.HEADER, ADMIN_KEY)).andExpect(status().isOk());
    }

    @Test
    void malformedRequestsAreInvalidRequestProblems() throws Exception {
        fixtures.post("/api/v1/admin/apps", ADMIN_KEY, "{not json")
                .andExpect(status().isBadRequest())
                .andExpect(content().contentTypeCompatibleWith(MediaType.APPLICATION_PROBLEM_JSON))
                .andExpect(jsonPath("$.code").value("INVALID_REQUEST"));
        fixtures.get("/api/v1/admin/apps/not-a-uuid", ADMIN_KEY)
                .andExpect(status().isBadRequest()).andExpect(jsonPath("$.code").value("INVALID_REQUEST"));
    }
}
