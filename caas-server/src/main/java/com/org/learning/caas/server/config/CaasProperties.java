package com.org.learning.caas.server.config;

import jakarta.validation.Valid;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;

import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.validation.annotation.Validated;

/**
 * {@code caas.*} settings. Startup fails when the admin key or the master-key password is missing; only the
 * {@code dev} profile supplies defaults for them.
 */
@ConfigurationProperties("caas")
@Validated
public record CaasProperties(@NotBlank String adminApiKey, @Valid @NotNull MasterKeyProperties masterKey) {

    /** Keeps the admin key out of logs and error messages. */
    @Override
    public String toString() {
        return "CaasProperties[adminApiKey=****, masterKey=" + masterKey + "]";
    }

    /** Where the PKCS12 file with the master key lives, and whether a missing one may be created (dev only). */
    public record MasterKeyProperties(@NotBlank String keystorePath, @NotBlank String keystorePassword,
                                      @NotBlank String alias, boolean createIfMissing) {

        @Override
        public String toString() {
            return "MasterKeyProperties[keystorePath=" + keystorePath + ", keystorePassword=****, alias=" + alias
                    + ", createIfMissing=" + createIfMissing + "]";
        }
    }
}
