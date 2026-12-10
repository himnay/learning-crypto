package com.org.learning.caas.console.web;

import static org.assertj.core.api.Assertions.assertThat;

import java.util.List;

import org.junit.jupiter.api.Test;

import com.org.learning.caas.console.client.model.KeyView;
import com.org.learning.caas.console.support.FakeCaasServerClient;

class KeyLabelsTest {

    private final KeyLabels labels = new KeyLabels();

    @Test
    void usageReadsTheWayTheServerLabelsIt() {
        assertThat(labels.usage(List.of("ENCRYPT", "DECRYPT"))).isEqualTo("Encrypt, Decrypt");
        assertThat(labels.usage(List.of("SIGN", "VERIFY"))).isEqualTo("Sign, Verify");
        assertThat(labels.usage(List.of("WRAP_KEY", "UNWRAP_KEY"))).isEqualTo("Wrap key, Unwrap key");
    }

    @Test
    void statusNamesTheNewAliasOfAKeyInGrace() {
        assertThat(labels.status(FakeCaasServerClient.GRACE_KEY)).isEqualTo("Grace → 20261209171050847");
        assertThat(labels.status(FakeCaasServerClient.ACTIVE_KEY)).isEqualTo("Active");
        assertThat(labels.status(key(List.of("ENCRYPT", "DECRYPT"), "DISABLED"))).isEqualTo("Disabled");
        assertThat(labels.status(key(List.of("ENCRYPT", "DECRYPT"), "EXPIRED"))).isEqualTo("Expired");
    }

    @Test
    void graceWordingFollowsTheKeysUsage() {
        assertThat(wording(FakeCaasServerClient.ACTIVE_KEY)).containsExactly("decrypts", "Re-encrypt data");
        assertThat(wording(FakeCaasServerClient.DUE_KEY)).containsExactly("verifies", "Re-sign data");
        assertThat(wording(key(List.of("WRAP_KEY", "UNWRAP_KEY"), "ACTIVE")))
                .containsExactly("unwraps", "Rewrap data keys");
    }

    private List<String> wording(KeyView key) {
        return List.of(labels.graceUse(key), labels.remedy(key));
    }

    private static KeyView key(List<String> usage, String status) {
        KeyView a = FakeCaasServerClient.ACTIVE_KEY;
        return new KeyView(a.alias(), a.applicationId(), a.profile(), a.format(), usage, status, false, a.environment(),
                a.description(), a.effectiveAt(), a.expiresAt(), a.validityYears(), null, null, null, a.createdAt(),
                a.updatedAt());
    }
}
