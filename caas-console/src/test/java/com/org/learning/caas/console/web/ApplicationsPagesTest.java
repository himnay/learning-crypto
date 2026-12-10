package com.org.learning.caas.console.web;

import static org.assertj.core.api.Assertions.assertThat;
import static org.hamcrest.Matchers.allOf;
import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.not;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.redirectedUrl;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.redirectedUrlPattern;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import org.junit.jupiter.api.Test;
import org.springframework.test.web.servlet.MvcResult;

import com.org.learning.caas.console.client.CaasServerException;
import com.org.learning.caas.console.support.ConsolePageTest;
import com.org.learning.caas.console.support.FakeCaasServerClient;

class ApplicationsPagesTest extends ConsolePageTest {

    static final String APP = FakeCaasServerClient.APP_ID.toString();

    @Test
    void homeListsApplications() throws Exception {
        mvc.perform(get("/")).andExpect(status().isOk()).andExpect(content().string(allOf(
                containsString("payments-service"), containsString("team-payments"),
                containsString("Register application"))));
    }

    @Test
    void registeringShowsTheApiKeyExactlyOnce() throws Exception {
        MvcResult posted = mvc.perform(post("/apps").param("name", "orders-service").param("owner", "team-orders")
                        .param("description", ""))
                .andExpect(status().is3xxRedirection()).andReturn();
        String created = posted.getResponse().getRedirectedUrl();
        assertThat(created).matches("/apps/[0-9a-f-]{36}/created");
        mvc.perform(get(created).flashAttrs(posted.getFlashMap())).andExpect(content().string(allOf(
                containsString(FakeCaasServerClient.NEW_API_KEY), containsString("You can't see this key again"))));
        mvc.perform(get(created)).andExpect(redirectedUrlPattern("/apps/*/details"));
        assertThat(caas.calls).contains("registerApplication|orders-service|team-orders|null");
    }

    @Test
    void theApiKeyPageIsNeverCached() throws Exception {
        MvcResult posted = mvc.perform(post("/apps").param("name", "orders-service").param("owner", "team-orders"))
                .andReturn();
        mvc.perform(get(posted.getResponse().getRedirectedUrl()).flashAttrs(posted.getFlashMap()))
                .andExpect(header().string("Cache-Control", "no-store"));
    }

    @Test
    void missingNameReRendersForm() throws Exception {
        mvc.perform(post("/apps").param("name", "").param("owner", "team"))
                .andExpect(status().isOk()).andExpect(content().string(containsString("Name is required")));
        assertThat(caas.calls).isEmpty();
    }

    @Test
    void serverRejectionShowsItsMessageOnTheForm() throws Exception {
        caas.failNext = new CaasServerException(409, "CONFLICT", "an application named orders-service already exists");
        mvc.perform(post("/apps").param("name", "orders-service").param("owner", "team"))
                .andExpect(status().isOk()).andExpect(content().string(containsString("already exists")));
    }

    /** The console has no login, so a form posted from another site must not reach the server. */
    @Test
    void crossSiteFormPostsAreRefused() throws Exception {
        mvc.perform(post("/apps").param("name", "evil").param("owner", "x").header("Origin", "http://evil.example"))
                .andExpect(status().isForbidden());
        mvc.perform(post("/apps").param("name", "evil").param("owner", "x").header("Sec-Fetch-Site", "cross-site"))
                .andExpect(status().isForbidden());
        assertThat(caas.calls).isEmpty();
        mvc.perform(post("/apps").param("name", "orders-service").param("owner", "team-orders")
                        .header("Origin", "http://localhost").header("Sec-Fetch-Site", "same-origin"))
                .andExpect(status().is3xxRedirection());
    }

    @Test
    void detailsTabShowsTheApplication() throws Exception {
        mvc.perform(get("/apps/" + APP + "/details")).andExpect(status().isOk()).andExpect(content().string(allOf(
                containsString("payments-service"), containsString("team-payments"), containsString("caas_Ab3dE9x…"),
                containsString("09 DEC 2026"), containsString("Rotation due"),
                containsString("http://caas.test/swagger-ui.html"),
                containsString("http://caas.test/api/v1/crypto/encrypt"),
                containsString("href=\"/apps/" + APP + "/keys\""), not(containsString("console-admin-secret")))));
        mvc.perform(get("/apps/" + APP)).andExpect(redirectedUrl("/apps/" + APP + "/details"));
    }

    @Test
    void unknownApplicationShowsTheServersAnswer() throws Exception {
        String unknown = "3f2b6c1e-0000-4000-8000-00000000ffff";
        mvc.perform(get("/apps/" + unknown + "/details")).andExpect(status().isNotFound())
                .andExpect(content().string(allOf(containsString("APPLICATION_NOT_FOUND"),
                        containsString("no application " + unknown))));
    }

    @Test
    void serverDownShowsBanner() throws Exception {
        caas.unavailable = true;
        mvc.perform(get("/")).andExpect(status().isServiceUnavailable())
                .andExpect(content().string(containsString("CaaS server is unreachable")));
    }
}
