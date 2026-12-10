package com.org.learning.caas.server.config;

import org.springdoc.core.models.GroupedOpenApi;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

import com.org.learning.caas.server.security.ApiKeyInterceptor;

import io.swagger.v3.oas.annotations.OpenAPIDefinition;
import io.swagger.v3.oas.annotations.enums.SecuritySchemeIn;
import io.swagger.v3.oas.annotations.enums.SecuritySchemeType;
import io.swagger.v3.oas.annotations.info.Info;
import io.swagger.v3.oas.annotations.security.SecurityScheme;

/**
 * Swagger UI has two groups: "crypto" for services calling CaaS with their application key, and "admin" for the
 * console's endpoints, which take the admin key. Both keys travel in the {@code X-API-Key} header. The documentation
 * itself needs no key, because the key check covers only {@code /api/v1/**}.
 */
@Configuration
@OpenAPIDefinition(info = @Info(title = "Crypto as a Service", version = "v1",
        description = "Encryption, signatures, data keys and hashing with keys that stay inside the service."))
@SecurityScheme(name = OpenApiConfig.API_KEY, type = SecuritySchemeType.APIKEY, in = SecuritySchemeIn.HEADER,
        paramName = ApiKeyInterceptor.HEADER)
public class OpenApiConfig {

    /** The security scheme's name, for {@code @SecurityRequirement} on the controllers. */
    public static final String API_KEY = "apiKey";

    @Bean
    GroupedOpenApi cryptoApi() {
        return GroupedOpenApi.builder()
                .group("crypto")
                .displayName("Crypto API (application key)")
                .pathsToMatch("/api/v1/crypto/**", "/api/v1/keys/**")
                .build();
    }

    @Bean
    GroupedOpenApi adminApi() {
        return GroupedOpenApi.builder()
                .group("admin")
                .displayName("Admin API (admin key)")
                .pathsToMatch("/api/v1/admin/**")
                .build();
    }
}
