package com.org.learning.caas.console.config;

import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.validation.annotation.Validated;

import jakarta.validation.constraints.NotBlank;

/** Where the CaaS server is, and the admin key to call it with. The console refuses to start without both. */
@ConfigurationProperties("caas.console")
@Validated
public record ConsoleProperties(@NotBlank String serverBaseUrl, @NotBlank String adminApiKey) {

    /** Never prints the admin key. */
    @Override
    public String toString() {
        return "ConsoleProperties[serverBaseUrl=" + serverBaseUrl + ", adminApiKey=****]";
    }
}
