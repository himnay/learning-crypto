package com.org.learning.caas.server.config;

import static org.assertj.core.api.Assertions.assertThat;

import org.junit.jupiter.api.Test;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;

class CaasPropertiesTest {

    private final ApplicationContextRunner runner = new ApplicationContextRunner()
            .withUserConfiguration(Bind.class)
            .withPropertyValues("caas.vault.address=http://127.0.0.1:8200", "caas.vault.transit-key=caas-master",
                    "caas.vault.secret-path=secret/caas/server", "caas.legacy-master-key.keystore-path=/tmp/old.p12",
                    "caas.legacy-master-key.alias=caas-master");

    @EnableConfigurationProperties(CaasProperties.class)
    static class Bind {
    }

    @Test
    void startupFailsWithoutCaasServersVaultLogin() {
        runner.run(ctx -> assertThat(ctx).hasFailed());
        runner.withPropertyValues("caas.vault.role-id=role").run(ctx -> assertThat(ctx).hasFailed());
    }

    @Test
    void bindsTheVaultLoginAndTheOldKeystore() {
        runner.withPropertyValues("caas.vault.role-id=role", "caas.vault.secret-id=secret",
                        "caas.legacy-master-key.keystore-password=pw")
                .run(ctx -> {
                    CaasProperties p = ctx.getBean(CaasProperties.class);
                    assertThat(p.vault().roleId()).isEqualTo("role");
                    assertThat(p.vault().secretId()).isEqualTo("secret");
                    assertThat(p.legacyMasterKey().keystorePassword()).isEqualTo("pw");
                });
    }

    /** A fresh install has no old keystore, so its password may be left out. */
    @Test
    void theOldKeystorePasswordIsOptional() {
        runner.withPropertyValues("caas.vault.role-id=role", "caas.vault.secret-id=secret")
                .run(ctx -> assertThat(ctx).hasNotFailed());
    }

    @Test
    void toStringHidesTheSecrets() {
        var p = new CaasProperties(
                new CaasProperties.VaultProperties("http://vault:8200", "role", "secret-id-value", "caas-master",
                        "secret/caas/server"),
                new CaasProperties.LegacyMasterKeyProperties("/tmp/old.p12", "store-secret", "caas-master"));
        assertThat(p.toString()).doesNotContain("secret-id-value").doesNotContain("store-secret")
                .contains("http://vault:8200").contains("/tmp/old.p12");
    }
}
