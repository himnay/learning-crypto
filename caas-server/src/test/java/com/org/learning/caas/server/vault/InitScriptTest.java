package com.org.learning.caas.server.vault;

import static org.assertj.core.api.Assertions.assertThat;

import org.junit.jupiter.api.Test;
import org.testcontainers.containers.Container.ExecResult;

import com.org.learning.caas.server.support.TestVault;
import com.org.learning.crypto.common.Bytes;

/**
 * What vault/init.sh promises, checked on the Vault it set up: docker compose runs it on every start, the master key
 * stays inside Vault, and each login can do only its own job.
 */
class InitScriptTest {

    static final String KEY = "transit/keys/" + TestVault.TRANSIT_KEY;

    @Test
    void runningItAgainKeepsTheKeysAndAChangedAdminKey() {
        var vault = new VaultClient(TestVault.address(), TestVault.ROLE_ID, TestVault.SECRET_ID);
        byte[] plaintext = Bytes.random(32);
        String ciphertext = vault.encrypt(TestVault.TRANSIT_KEY, plaintext);

        ExecResult again = TestVault.runInitScript();

        assertThat(again.getExitCode()).as(again.getStdout() + again.getStderr()).isZero();
        assertThat(vault.readSecret(TestVault.SECRET_PATH)).containsEntry("admin-api-key", TestVault.ADMIN_API_KEY);
        var signedInAgain = new VaultClient(TestVault.address(), TestVault.ROLE_ID, TestVault.SECRET_ID);
        assertThat(signedInAgain.decrypt(TestVault.TRANSIT_KEY, ciphertext)).isEqualTo(plaintext);
    }

    @Test
    void runningItAgainKeepsAChangedUiPassword() {
        TestVault.vault("write", "auth/userpass/users/admin/password", "password=changed-in-the-ui");
        try {
            ExecResult again = TestVault.runInitScript();

            assertThat(again.getExitCode()).as(again.getStdout() + again.getStderr()).isZero();
            ExecResult login = TestVault.vaultAs("", "write", "auth/userpass/login/admin", "password=changed-in-the-ui");
            assertThat(login.getExitCode()).as(login.getStderr()).isZero();
        } finally {
            // Back to what the script creates: without the user, it makes it again.
            TestVault.vault("delete", "auth/userpass/users/admin");
            TestVault.runInitScript();
        }
    }

    @Test
    void runningItAgainKeepsCaasServersSecretId() {
        // Replacing it, even with the same value, would fail caas-server's logins for a moment on every run.
        String before = secretIdAccessor();

        ExecResult again = TestVault.runInitScript();

        assertThat(again.getExitCode()).as(again.getStdout() + again.getStderr()).isZero();
        assertThat(secretIdAccessor()).isEqualTo(before);
    }

    @Test
    void theMasterKeyCannotBeExportedEvenWithTheRootToken() {
        ExecResult export = TestVault.shell("VAULT_ADDR=http://127.0.0.1:8200 VAULT_TOKEN=$(cat /tmp/root-token)"
                + " vault read transit/export/encryption-key/" + TestVault.TRANSIT_KEY);
        assertThat(export.getExitCode()).isNotZero();
        assertThat(export.getStderr()).contains("not exportable");
    }

    @Test
    void caasServerCanUseTheMasterKeyButNotReadOrRotateIt() {
        String token = TestVault.serverToken();
        assertThat(TestVault.vaultAs(token, "write", "transit/encrypt/" + TestVault.TRANSIT_KEY, "plaintext=aGk=")
                .getExitCode()).isZero();
        for (ExecResult refused : new ExecResult[] {TestVault.vaultAs(token, "read", KEY),
                TestVault.vaultAs(token, "write", "-f", KEY + "/rotate"),
                TestVault.vaultAs(token, "kv", "get", "secret/caas/other")}) {
            assertThat(refused.getExitCode()).isNotZero();
            assertThat(refused.getStderr()).contains("permission denied");
        }
    }

    @Test
    void theUiLoginCanSeeAndRotateTheMasterKey() {
        String token = TestVault.adminToken();
        assertThat(TestVault.vaultAs(token, "read", KEY).getExitCode()).isZero();
        assertThat(TestVault.vaultAs(token, "write", "-f", KEY + "/rotate").getExitCode()).isZero();
    }

    @Test
    void theAuditLogRecordsRequestsWithSecretsHashed() {
        TestVault.serverToken();
        ExecResult logins = TestVault.shell("grep -c auth/approle/login /vault/logs/audit.log");
        ExecResult secrets = TestVault.shell("grep -c " + TestVault.SECRET_ID + " /vault/logs/audit.log");
        assertThat(Integer.parseInt(logins.getStdout().strip())).isPositive();
        assertThat(secrets.getStdout().strip()).isEqualTo("0");
    }

    private static String secretIdAccessor() {
        return TestVault.vault("write", "-field=secret_id_accessor", "auth/approle/role/caas-server/secret-id/lookup",
                "secret_id=" + TestVault.SECRET_ID).strip();
    }
}
