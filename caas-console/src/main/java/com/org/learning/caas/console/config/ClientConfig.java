package com.org.learning.caas.console.config;

import java.time.Clock;

import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.web.client.RestClient;

import com.org.learning.caas.console.client.CaasServerClient;
import com.org.learning.caas.console.client.RestCaasServerClient;

@Configuration(proxyBeanMethods = false)
public class ClientConfig {

    /** The header the CaaS server reads API keys from. */
    static final String API_KEY_HEADER = "X-API-Key";

    /** Every request carries the admin key, so no controller ever handles it. */
    @Bean
    RestClient caasRestClient(RestClient.Builder builder, ConsoleProperties properties) {
        return builder.baseUrl(properties.serverBaseUrl())
                .defaultHeader(API_KEY_HEADER, properties.adminApiKey())
                .build();
    }

    @Bean
    CaasServerClient caasServerClient(RestClient caasRestClient) {
        return new RestCaasServerClient(caasRestClient);
    }

    @Bean
    Clock clock() {
        return Clock.systemDefaultZone();
    }
}
