package com.org.learning.caas.console.web;

import static org.assertj.core.api.Assertions.assertThat;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.context.annotation.Import;

import com.org.learning.caas.console.support.ConsoleTestConfig;

/**
 * Flash messages live in the HTTP session. Its id must travel only in the cookie: a {@code ;jsessionid=} in a
 * redirect would put it in the address bar, the browser history and the Referer of the next request. MockMvc never
 * rewrites URLs, so this test talks to the real embedded server.
 */
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT, properties = {
        "caas.console.server-base-url=http://caas.test", "caas.console.admin-api-key=console-admin-secret"})
@Import(ConsoleTestConfig.class)
class SessionTrackingTest {

    @Value("${local.server.port}")
    int port;

    @Test
    void theFirstRedirectOfASessionKeepsTheSessionIdOutOfTheUrl() throws Exception {
        HttpClient http = HttpClient.newBuilder().followRedirects(HttpClient.Redirect.NEVER).build();
        HttpRequest register = HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + port + "/apps"))
                .header("Content-Type", "application/x-www-form-urlencoded")
                .POST(HttpRequest.BodyPublishers.ofString("name=orders-service&owner=team-orders"))
                .build();

        HttpResponse<Void> answer = http.send(register, HttpResponse.BodyHandlers.discarding());

        assertThat(answer.statusCode()).isEqualTo(302);
        assertThat(answer.headers().firstValue("Set-Cookie")).hasValueSatisfying(
                cookie -> assertThat(cookie).startsWith("JSESSIONID="));
        assertThat(answer.headers().firstValue("Location")).hasValueSatisfying(
                location -> assertThat(location).endsWith("/created").doesNotContainIgnoringCase("jsessionid"));
    }
}
