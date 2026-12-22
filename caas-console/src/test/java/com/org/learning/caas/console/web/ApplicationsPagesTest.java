package com.org.learning.caas.console.web;

import static org.assertj.core.api.Assertions.assertThat;
import static org.hamcrest.Matchers.allOf;
import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.not;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.cookie;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.redirectedUrl;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.redirectedUrlPattern;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import java.time.Instant;
import java.util.List;
import java.util.UUID;

import org.junit.jupiter.api.Test;
import org.springframework.test.web.servlet.MvcResult;

import com.org.learning.caas.console.client.CaasServerException;
import com.org.learning.caas.console.client.model.AppSummary;
import com.org.learning.caas.console.client.model.KeyCounts;
import com.org.learning.caas.console.support.ConsolePageTest;
import com.org.learning.caas.console.support.FakeCaasServerClient;

import jakarta.servlet.http.Cookie;

class ApplicationsPagesTest extends ConsolePageTest {

    static final String APP = FakeCaasServerClient.APP_ID.toString();
    /** Registered an hour after payments-service, so it is the newest application. */
    static final UUID ORDERS_ID = UUID.fromString("3f2b6c1e-0000-4000-8000-000000000002");

    @Test
    void homeOpensTheKeyInventoryOfTheNewestApplication() throws Exception {
        addOrders();
        mvc.perform(get("/")).andExpect(redirectedUrl("/apps/" + ORDERS_ID + "/keys"));
    }

    /** The cookie must cover "/", or the browser would never send it back to the home page. */
    @Test
    void homeReturnsToTheApplicationLastOpened() throws Exception {
        addOrders();
        mvc.perform(get("/apps/" + APP + "/keys")).andExpect(cookie().value("caas-app", APP))
                .andExpect(cookie().path("caas-app", "/")).andExpect(cookie().httpOnly("caas-app", true))
                .andExpect(cookie().sameSite("caas-app", "Lax"));
        mvc.perform(get("/").cookie(new Cookie("caas-app", APP))).andExpect(redirectedUrl("/apps/" + APP + "/keys"));
    }

    @Test
    void homeIgnoresACookieThatNamesNoListedApplication() throws Exception {
        addOrders();
        for (String stale : new String[] {"3f2b6c1e-0000-4000-8000-00000000ffff", "not-a-uuid"}) {
            mvc.perform(get("/").cookie(new Cookie("caas-app", stale)))
                    .andExpect(redirectedUrl("/apps/" + ORDERS_ID + "/keys"));
        }
    }

    @Test
    void homeWithoutApplicationsAsksForOneFirst() throws Exception {
        caas.apps.clear();
        caas.keys.clear();
        mvc.perform(get("/")).andExpect(status().isOk()).andExpect(content().string(allOf(
                containsString("Key inventory"), containsString("Register an application first"),
                containsString("href=\"/apps/new\""), not(containsString("Request new key")))));
    }

    @Test
    void applicationsPageListsApplications() throws Exception {
        mvc.perform(get("/apps")).andExpect(status().isOk()).andExpect(content().string(allOf(
                containsString("payments-service"), containsString("team-payments"),
                containsString("Register application"), containsString("href=\"/apps/" + APP + "/keys\""))));
    }

    @Test
    void anApplicationOpensOnItsKeyInventory() throws Exception {
        mvc.perform(get("/apps/" + APP)).andExpect(redirectedUrl("/apps/" + APP + "/keys"));
    }

    @Test
    void switcherBesideTheTabsLeadsToTheOtherApplications() throws Exception {
        addOrders();
        for (String page : new String[] {"/keys", "/details", "/keys/20261209171050847"}) {
            mvc.perform(get("/apps/" + APP + page)).andExpect(status().isOk()).andExpect(content().string(allOf(
                    containsString("Switch application"), containsString("href=\"/apps/" + ORDERS_ID + "/keys\""),
                    containsString("orders-service"), containsString("All applications"),
                    containsString("href=\"/apps/new\""))));
        }
    }

    @Test
    void registeringShowsTheApiKeyExactlyOnce() throws Exception {
        MvcResult posted = mvc.perform(post("/apps").param("name", "orders-service").param("owner", "team-orders")
                        .param("description", ""))
                .andExpect(status().is3xxRedirection()).andReturn();
        String created = posted.getResponse().getRedirectedUrl();
        assertThat(created).matches("/apps/[0-9a-f-]{36}/created");
        mvc.perform(get(created).flashAttrs(posted.getFlashMap())).andExpect(content().string(allOf(
                containsString(FakeCaasServerClient.NEW_API_KEY), containsString("You can't see this key again"),
                containsString("href=\"" + created.replace("/created", "/keys") + "\""))));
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

    /**
     * A web page can point its own domain at 127.0.0.1 (DNS rebinding). The browser then treats the console as that
     * page's own site, so the cross-site check passes, but every request still names the page's domain as its Host.
     */
    @Test
    void requestsAddressedToAnotherHostAreRefused() throws Exception {
        mvc.perform(get("/apps").header("Host", "evil.example:8081")).andExpect(status().isForbidden());
        mvc.perform(post("/apps").param("name", "evil").param("owner", "x").header("Host", "evil.example:8081")
                        .header("Origin", "http://evil.example:8081").header("Sec-Fetch-Site", "same-origin"))
                .andExpect(status().isForbidden());
        assertThat(caas.calls).isEmpty();
        for (String host : List.of("localhost:8081", "127.0.0.1:8081", "[::1]:8081")) {
            mvc.perform(get("/apps").header("Host", host)).andExpect(status().isOk());
        }
    }

    @Test
    void detailsTabShowsTheApplication() throws Exception {
        mvc.perform(get("/apps/" + APP + "/details")).andExpect(status().isOk()).andExpect(content().string(allOf(
                containsString("payments-service"), containsString("team-payments"), containsString("caas_Ab3dE9x…"),
                containsString("09 DEC 2026"), containsString("Rotation due"),
                containsString("http://caas.test/swagger-ui.html"),
                containsString("http://caas.test/api/v1/crypto/encrypt"),
                containsString("href=\"/apps/" + APP + "/keys\""), not(containsString("console-admin-secret")))));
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

    private void addOrders() {
        caas.apps.put(ORDERS_ID, new AppSummary(ORDERS_ID, "orders-service", "team-orders", null, "caas_Zx9yW8v",
                new KeyCounts(0, 0, 0, 0, 0), Instant.parse("2026-12-09T10:00:00Z")));
    }
}
