package com.org.learning.caas.console.client;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.springframework.test.web.client.match.MockRestRequestMatchers.header;
import static org.springframework.test.web.client.match.MockRestRequestMatchers.jsonPath;
import static org.springframework.test.web.client.match.MockRestRequestMatchers.method;
import static org.springframework.test.web.client.match.MockRestRequestMatchers.requestTo;
import static org.springframework.test.web.client.response.MockRestResponseCreators.withStatus;
import static org.springframework.test.web.client.response.MockRestResponseCreators.withSuccess;

import java.net.ConnectException;
import java.time.Instant;
import java.util.UUID;

import org.junit.jupiter.api.Test;
import org.springframework.http.HttpMethod;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.test.web.client.MockRestServiceServer;
import org.springframework.web.client.RestClient;

import com.org.learning.caas.console.client.model.RegisteredApp;

class RestCaasServerClientTest {

    static final UUID APP = UUID.fromString("3f2b6c1e-0000-4000-8000-000000000001");
    RestClient.Builder builder = RestClient.builder().baseUrl("http://caas.test").defaultHeader("X-API-Key", "admin-key");
    MockRestServiceServer server = MockRestServiceServer.bindTo(builder).build();
    RestCaasServerClient client = new RestCaasServerClient(builder.build());

    @Test
    void listsKeysWithFiltersAndTheAdminKey() {
        server.expect(requestTo("http://caas.test/api/v1/admin/apps/" + APP + "/keys?environment=PROD&status=GRACE"))
                .andExpect(header("X-API-Key", "admin-key"))
                .andRespond(withSuccess("""
                        [{"alias":"20250115093011422","applicationId":"%s","profile":"JWE-A256KW","format":"AES 256",
                          "usage":["ENCRYPT","DECRYPT"],"status":"GRACE","rotationDue":false,"environment":"PROD",
                          "description":null,"effectiveAt":"2025-01-15T09:30:11.422Z","expiresAt":"2027-01-15T09:30:11.422Z",
                          "validityYears":2,"rotatedFrom":null,"rotatedTo":"20261209171050847",
                          "rotatedAt":"2026-12-09T17:10:50.847Z","createdAt":"2025-01-15T09:30:11.422Z",
                          "updatedAt":"2026-12-09T17:10:50.847Z","unknownField":1}]""".formatted(APP),
                        MediaType.APPLICATION_JSON));
        assertThat(client.listKeys(APP, "PROD", "GRACE", " ")).singleElement().satisfies(k -> {
            assertThat(k.rotatedTo()).isEqualTo("20261209171050847");
            assertThat(k.expiresAt()).isEqualTo(Instant.parse("2027-01-15T09:30:11.422Z"));
        });
        server.verify();
    }

    @Test
    void registerPostsJson() {
        server.expect(requestTo("http://caas.test/api/v1/admin/apps")).andExpect(method(HttpMethod.POST))
                .andExpect(jsonPath("$.name").value("orders-service")).andExpect(jsonPath("$.owner").value("team-orders"))
                .andRespond(withStatus(HttpStatus.CREATED).contentType(MediaType.APPLICATION_JSON).body("""
                        {"id":"%s","name":"orders-service","owner":"team-orders","description":null,
                         "apiKey":"caas_k","apiKeyPrefix":"caas_k","createdAt":"2026-12-09T12:00:00Z"}""".formatted(APP)));
        assertThat(client.registerApplication("orders-service", "team-orders", null).apiKey()).isEqualTo("caas_k");
    }

    @Test
    void rotateSendsTheOldKeysExpiry() {
        server.expect(requestTo("http://caas.test/api/v1/admin/keys/20261209171050847/rotate"))
                .andExpect(method(HttpMethod.POST)).andExpect(jsonPath("$.validityYears").value(2))
                .andExpect(jsonPath("$.oldKeyExpiresAt").value("2027-03-31T23:59:59.999Z"))
                .andRespond(withStatus(HttpStatus.CREATED).contentType(MediaType.APPLICATION_JSON)
                        .body("{\"alias\":\"20261209171050848\",\"rotationDue\":false,\"validityYears\":2}"));
        assertThat(client.rotateKey("20261209171050847", 2, Instant.parse("2027-03-31T23:59:59.999Z")).alias())
                .isEqualTo("20261209171050848");
        server.verify();
    }

    @Test
    void problemResponsesBecomeCaasServerExceptions() {
        server.expect(requestTo("http://caas.test/api/v1/admin/keys/20261209171050847/rotate"))
                .andRespond(withStatus(HttpStatus.CONFLICT).contentType(MediaType.APPLICATION_PROBLEM_JSON)
                        .body("{\"code\":\"KEY_EXPIRED\",\"detail\":\"key 20261209171050847 expired\"}"));
        assertThatThrownBy(() -> client.rotateKey("20261209171050847", 2, null))
                .isInstanceOfSatisfying(CaasServerException.class, e -> {
                    assertThat(e.status()).isEqualTo(409);
                    assertThat(e.code()).isEqualTo("KEY_EXPIRED");
                    assertThat(e.detail()).isEqualTo("key 20261209171050847 expired");
                });
    }

    /** A proxy in front of the server may answer with HTML; that is still an error the console can show. */
    @Test
    void nonProblemErrorsStillBecomeCaasServerExceptions() {
        server.expect(requestTo("http://caas.test/api/v1/admin/apps"))
                .andRespond(withStatus(HttpStatus.BAD_GATEWAY).contentType(MediaType.TEXT_HTML)
                        .body("<html><body>proxy error</body></html>"));
        assertThatThrownBy(client::listApplications).isInstanceOfSatisfying(CaasServerException.class, e -> {
            assertThat(e.status()).isEqualTo(502);
            assertThat(e.code()).isNull();
            assertThat(e.detail()).isEqualTo("the CaaS server answered HTTP 502");
        });
    }

    @Test
    void connectionFailureBecomesUnavailable() {
        server.expect(requestTo("http://caas.test/api/v1/admin/apps")).andRespond(request -> {
            throw new ConnectException("refused");
        });
        assertThatThrownBy(client::listApplications).isInstanceOf(CaasServerUnavailableException.class);
    }

    @Test
    void registeredAppNeverPrintsTheFullApiKey() {
        String apiKey = "caas_" + "s".repeat(43);
        RegisteredApp app = new RegisteredApp(APP, "orders-service", "team-orders", null, apiKey, apiKey.substring(0, 12),
                Instant.EPOCH);
        assertThat(app.toString()).doesNotContain(apiKey).contains(apiKey.substring(0, 12));
    }
}
