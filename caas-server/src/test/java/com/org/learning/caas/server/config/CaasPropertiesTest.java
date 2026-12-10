package com.org.learning.caas.server.config;

import static org.assertj.core.api.Assertions.assertThat;

import org.junit.jupiter.api.Test;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;

class CaasPropertiesTest {

    private final ApplicationContextRunner runner = new ApplicationContextRunner()
            .withUserConfiguration(Bind.class)
            .withPropertyValues("caas.master-key.keystore-path=/tmp/caas-test.p12",
                    "caas.master-key.keystore-password=pw", "caas.master-key.alias=caas-master");

    @EnableConfigurationProperties(CaasProperties.class)
    static class Bind {
    }

    @Test
    void startupFailsWithoutAdminKey() {
        runner.run(ctx -> assertThat(ctx).hasFailed());
    }

    @Test
    void bindsAdminKeyAndMasterKeySettings() {
        runner.withPropertyValues("caas.admin-api-key=k", "caas.master-key.create-if-missing=true")
                .run(ctx -> {
                    CaasProperties p = ctx.getBean(CaasProperties.class);
                    assertThat(p.adminApiKey()).isEqualTo("k");
                    assertThat(p.masterKey().createIfMissing()).isTrue();
                });
    }

    @Test
    void toStringHidesTheSecrets() {
        var p = new CaasProperties("admin-secret",
                new CaasProperties.MasterKeyProperties("/tmp/x.p12", "store-secret", "caas-master", false));
        assertThat(p.toString()).doesNotContain("admin-secret").doesNotContain("store-secret").contains("/tmp/x.p12");
    }
}
