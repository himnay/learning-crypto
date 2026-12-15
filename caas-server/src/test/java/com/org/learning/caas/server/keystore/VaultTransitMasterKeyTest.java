package com.org.learning.caas.server.keystore;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.nio.charset.StandardCharsets;
import java.util.List;

import org.junit.jupiter.api.Test;

import com.org.learning.caas.server.support.TestVault;
import com.org.learning.caas.server.vault.VaultClient;
import com.org.learning.crypto.common.Bytes;

class VaultTransitMasterKeyTest {

    private final VaultTransitMasterKey masterKey = new VaultTransitMasterKey(
            new VaultClient(TestVault.address(), TestVault.ROLE_ID, TestVault.SECRET_ID), TestVault.TRANSIT_KEY);

    @Test
    void wrapsEveryMaterialLengthTheProfilesUseAsVaultCiphertext() {
        for (int n : new int[] {16, 32, 48, 64}) {
            byte[] material = Bytes.random(n);
            byte[] wrapped = masterKey.wrap(material);
            assertThat(new String(wrapped, StandardCharsets.US_ASCII)).matches("vault:v\\d+:[A-Za-z0-9+/]+=*");
            assertThat(masterKey.unwrap(wrapped)).isEqualTo(material);
        }
    }

    /** Stored with every key it wraps: a different alias would make those keys look foreign to the server. */
    @Test
    void aliasNamesVaultTransitAndTheKey() {
        assertThat(masterKey.alias()).isEqualTo("vault-transit:caas-master");
    }

    @Test
    void versionIsReadFromTheCiphertext() {
        assertThat(VaultTransitMasterKey.version("vault:v12:AAAA".getBytes(StandardCharsets.US_ASCII))).isEqualTo(12);
        assertThatThrownBy(() -> VaultTransitMasterKey.version(new byte[40]))
                .isInstanceOf(IllegalArgumentException.class);
    }

    @Test
    void rewrapMovesWrappedMaterialToTheNewestKeyVersion() {
        byte[] material = Bytes.random(32);
        byte[] wrapped = masterKey.wrap(material);
        TestVault.rotateMasterKey();
        byte[] rewrapped = masterKey.rewrap(List.of(wrapped)).getFirst();
        assertThat(VaultTransitMasterKey.version(rewrapped)).isEqualTo(VaultTransitMasterKey.version(wrapped) + 1);
        assertThat(masterKey.unwrap(rewrapped)).isEqualTo(material);
    }
}
