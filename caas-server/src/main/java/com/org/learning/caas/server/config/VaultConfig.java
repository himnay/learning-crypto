package com.org.learning.caas.server.config;

import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

import com.org.learning.caas.server.keystore.MasterKeyMigration;
import com.org.learning.caas.server.keystore.VaultTransitMasterKey;
import com.org.learning.caas.server.persistence.CryptoKeyRepository;
import com.org.learning.caas.server.security.AdminApiKey;
import com.org.learning.caas.server.vault.VaultClient;

/** The Vault client, and what the server takes from Vault: the master key, and the admin API key at startup. */
@Configuration(proxyBeanMethods = false)
public class VaultConfig {

    @Bean
    VaultClient vaultClient(CaasProperties properties) {
        CaasProperties.VaultProperties vault = properties.vault();
        return new VaultClient(vault.address(), vault.roleId(), vault.secretId());
    }

    @Bean
    VaultTransitMasterKey masterKey(VaultClient vault, CaasProperties properties) {
        return new VaultTransitMasterKey(vault, properties.vault().transitKey());
    }

    /** Read once: a server that can't get it from Vault doesn't start. */
    @Bean
    AdminApiKey adminApiKey(VaultClient vault, CaasProperties properties) {
        String path = properties.vault().secretPath();
        return AdminApiKey.from(vault.readSecret(path), path);
    }

    /** Spring Boot runs it at startup, as an {@link org.springframework.boot.ApplicationRunner}. */
    @Bean
    MasterKeyMigration masterKeyMigration(CryptoKeyRepository keys, VaultTransitMasterKey masterKey,
            CaasProperties properties) {
        return new MasterKeyMigration(keys, masterKey, properties.legacyMasterKey());
    }
}
