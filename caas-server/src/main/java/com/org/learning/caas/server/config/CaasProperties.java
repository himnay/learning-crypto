package com.org.learning.caas.server.config;

import jakarta.validation.Valid;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;

import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.validation.annotation.Validated;

/**
 * {@code caas.*} settings. Vault holds the server's secrets: the master key, as a Transit key, and the admin API key,
 * in its key-value store. Startup fails without caas-server's AppRole login for Vault; only the {@code dev} profile
 * supplies one.
 */
@ConfigurationProperties("caas")
@Validated
public record CaasProperties(@Valid @NotNull VaultProperties vault,
                             @Valid @NotNull LegacyMasterKeyProperties legacyMasterKey) {

    /**
     * Where Vault is, caas-server's AppRole login, the Transit key that wraps every key's material, and the key-value
     * entry ({@code mount/path}, as {@code vault kv} writes it) that holds {@code admin-api-key}.
     */
    public record VaultProperties(@NotBlank String address, @NotBlank String roleId, @NotBlank String secretId,
                                  @NotBlank String transitKey, @NotBlank String secretPath) {

        @Override
        public String toString() {
            return "VaultProperties[address=" + address + ", roleId=" + roleId + ", secretId=****, transitKey="
                    + transitKey + ", secretPath=" + secretPath + "]";
        }
    }

    /**
     * The PKCS12 master key from before Vault. It is opened only while the database still has keys it wrapped, to
     * move them under Vault, so a fresh install needs neither the file nor its password.
     */
    public record LegacyMasterKeyProperties(String keystorePath, String keystorePassword, String alias) {

        @Override
        public String toString() {
            return "LegacyMasterKeyProperties[keystorePath=" + keystorePath + ", keystorePassword=****, alias=" + alias
                    + "]";
        }
    }
}
