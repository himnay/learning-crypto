package com.org.learning.caas.server.vault;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.util.List;

import org.junit.jupiter.api.Test;

import com.org.learning.caas.server.support.TestVault;
import com.org.learning.crypto.common.Bytes;

/** Against a real Vault, signed in as caas-server with the login vault/init.sh creates. */
class VaultClientTest {

    static final String KEY = TestVault.TRANSIT_KEY;

    private final VaultClient vault = new VaultClient(TestVault.address(), TestVault.ROLE_ID, TestVault.SECRET_ID);

    @Test
    void encryptsWithTheTransitKeyAndDecryptsBack() {
        byte[] plaintext = Bytes.random(32);
        String ciphertext = vault.encrypt(KEY, plaintext);
        assertThat(ciphertext).matches("vault:v\\d+:[A-Za-z0-9+/]+=*");
        assertThat(vault.decrypt(KEY, ciphertext)).isEqualTo(plaintext);
    }

    @Test
    void decryptRefusesATamperedCiphertext() {
        String ciphertext = vault.encrypt(KEY, Bytes.random(32));
        int last = ciphertext.length() - 2;
        String tampered = ciphertext.substring(0, last) + (ciphertext.charAt(last) == 'A' ? 'B' : 'A')
                + ciphertext.substring(last + 1);
        assertThatThrownBy(() -> vault.decrypt(KEY, tampered)).isInstanceOf(VaultException.class)
                .hasMessageContaining("message authentication failed");
    }

    @Test
    void rewrapMovesACiphertextToTheNewestKeyVersion() {
        byte[] plaintext = Bytes.random(32);
        String old = vault.encrypt(KEY, plaintext);
        int version = Integer.parseInt(old.replaceFirst("^vault:v(\\d+):.*$", "$1"));
        TestVault.rotateMasterKey();
        List<String> rewrapped = vault.rewrap(KEY, List.of(old));
        assertThat(rewrapped).singleElement().asString().startsWith("vault:v" + (version + 1) + ":");
        assertThat(vault.decrypt(KEY, rewrapped.getFirst())).isEqualTo(plaintext);
    }

    @Test
    void readsAnEntryFromTheKeyValueStore() {
        assertThat(vault.readSecret(TestVault.SECRET_PATH)).containsEntry("admin-api-key", TestVault.ADMIN_API_KEY);
    }

    @Test
    void signsInAgainWhenVaultRevokesItsToken() {
        vault.encrypt(KEY, Bytes.random(16));
        TestVault.revokeServerTokens();
        byte[] plaintext = Bytes.random(16);
        assertThat(vault.decrypt(KEY, vault.encrypt(KEY, plaintext))).isEqualTo(plaintext);
    }

    @Test
    void refusesWhatItsPolicyDoesNotAllow() {
        assertThatThrownBy(() -> vault.readSecret("secret/caas/other")).isInstanceOf(VaultException.class)
                .hasMessageContaining("permission denied");
    }

    @Test
    void aWrongSecretIdFailsNamingTheLoginButNotTheSecret() {
        var wrong = new VaultClient(TestVault.address(), TestVault.ROLE_ID, "not-the-secret-id");
        assertThatThrownBy(() -> wrong.encrypt(KEY, Bytes.random(16))).isInstanceOf(VaultException.class)
                .hasMessageContaining("AppRole").hasMessageContaining("invalid role or secret ID")
                .hasMessageNotContaining("not-the-secret-id");
    }

    @Test
    void anUnreachableVaultFailsNamingTheAddress() {
        var nowhere = new VaultClient("http://127.0.0.1:1", TestVault.ROLE_ID, TestVault.SECRET_ID);
        assertThatThrownBy(() -> nowhere.encrypt(KEY, Bytes.random(16))).isInstanceOf(VaultException.class)
                .hasMessageContaining("cannot reach Vault at http://127.0.0.1:1");
    }
}
