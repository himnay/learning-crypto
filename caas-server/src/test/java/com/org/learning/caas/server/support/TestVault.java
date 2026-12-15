package com.org.learning.caas.server.support;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;

import org.testcontainers.containers.Container.ExecResult;
import org.testcontainers.containers.GenericContainer;
import org.testcontainers.containers.wait.strategy.Wait;
import org.testcontainers.utility.DockerImageName;
import org.testcontainers.utility.MountableFile;

/**
 * One Vault for the whole test run, set up like the one in docker-compose.yml: server mode with the repository's
 * {@code vault/config/vault.hcl}, then the repository's {@code vault/init.sh}, which initialises and unseals it and
 * creates the Transit key, the policies and the logins. Tests sign in as caas-server, like the real server, so a
 * permission the script forgets fails them.
 *
 * <p>The admin API key is then changed to {@link #ADMIN_API_KEY}, so passing tests prove the server read it from Vault
 * rather than used the dev value.
 */
public final class TestVault {

    public static final String ROLE_ID = "dev-caas-server-role";
    public static final String SECRET_ID = "dev-caas-server-secret";
    public static final String TRANSIT_KEY = "caas-master";
    public static final String SECRET_PATH = "secret/caas/server";
    public static final String ADMIN_API_KEY = "test-admin-key";

    /** Maven and IDEs run the tests in the caas-server directory, and vault/ is next to it. */
    private static final Path VAULT_DIR = Path.of("..", "vault").toAbsolutePath().normalize();
    /** Vault's address inside its own container, where init.sh and the vault commands below run. */
    private static final String INSIDE = "VAULT_ADDR=http://127.0.0.1:8200";
    /** Where init.sh keeps the unseal key and the root token; docker-compose.yml gives it a volume instead. */
    private static final String SECRETS_DIR = "SECRETS_DIR=/tmp";

    private static final GenericContainer<?> CONTAINER = start();
    private static final String ROOT_TOKEN = exec("cat", "/tmp/root-token").strip();

    static {
        vault("kv", "put", SECRET_PATH, "admin-api-key=" + ADMIN_API_KEY);
    }

    private TestVault() {
    }

    /** Vault's address from the tests' side of the container. */
    public static String address() {
        return "http://" + CONTAINER.getHost() + ":" + CONTAINER.getMappedPort(8200);
    }

    /** Runs vault/init.sh again, as every {@code docker compose up} does. */
    public static ExecResult runInitScript() {
        return execResult("env", INSIDE, SECRETS_DIR, "sh", "/vault/scripts/init.sh");
    }

    /** Runs a {@code vault} command with the root token and returns its output; a failing command fails the test. */
    public static String vault(String... args) {
        List<String> command = new ArrayList<>(List.of("env", INSIDE, "VAULT_TOKEN=" + ROOT_TOKEN, "vault"));
        command.addAll(List.of(args));
        return exec(command.toArray(String[]::new));
    }

    /** Runs a {@code vault} command with {@code token}; the caller checks how it went. */
    public static ExecResult vaultAs(String token, String... args) {
        List<String> command = new ArrayList<>(List.of("env", INSIDE, "VAULT_TOKEN=" + token, "vault"));
        command.addAll(List.of(args));
        return execResult(command.toArray(String[]::new));
    }

    /** Signs in with caas-server's AppRole login and returns the token. */
    public static String serverToken() {
        return vault("write", "-field=token", "auth/approle/login", "role_id=" + ROLE_ID, "secret_id=" + SECRET_ID)
                .strip();
    }

    /** Signs in as the web UI's {@code admin} user and returns the token. */
    public static String adminToken() {
        return vault("write", "-field=token", "auth/userpass/login/admin", "password=dev-vault-password").strip();
    }

    /** Runs a shell command in the Vault container; the caller checks how it went. */
    public static ExecResult shell(String command) {
        return execResult("sh", "-c", command);
    }

    /** Adds a version to the master key, as the Rotate button in Vault's UI does. */
    public static void rotateMasterKey() {
        vault("write", "-f", "transit/keys/" + TRANSIT_KEY + "/rotate");
    }

    /** Revokes every token caas-server's AppRole login has handed out, and returns once they no longer work. */
    public static void revokeServerTokens() {
        vault("lease", "revoke", "-sync", "-prefix", "auth/approle/login");
    }

    @SuppressWarnings("resource") // stopped by Testcontainers when the test JVM exits
    private static GenericContainer<?> start() {
        if (!Files.isRegularFile(VAULT_DIR.resolve("init.sh"))) {
            throw new IllegalStateException("no vault/init.sh in " + VAULT_DIR + "; run the tests from caas-server/");
        }
        GenericContainer<?> vault = new GenericContainer<>(DockerImageName.parse("hashicorp/vault:2.2.2"))
                .withCopyFileToContainer(MountableFile.forHostPath(VAULT_DIR.resolve("config/vault.hcl")),
                        "/vault/config/vault.hcl")
                .withCopyFileToContainer(MountableFile.forHostPath(VAULT_DIR.resolve("init.sh")),
                        "/vault/scripts/init.sh")
                .withCreateContainerCmdModifier(cmd -> cmd.withEntrypoint("vault", "server",
                        "-config=/vault/config/vault.hcl"))
                .withExposedPorts(8200)
                .waitingFor(Wait.forLogMessage(".*Vault server started!.*\\n", 1));
        vault.start();
        ExecResult init = execResult(vault, "env", INSIDE, SECRETS_DIR, "sh", "/vault/scripts/init.sh");
        if (init.getExitCode() != 0) {
            throw new IllegalStateException("vault/init.sh failed:\n" + init.getStdout() + init.getStderr());
        }
        return vault;
    }

    private static String exec(String... command) {
        ExecResult result = execResult(command);
        if (result.getExitCode() != 0) {
            throw new IllegalStateException(String.join(" ", command).replace(ROOT_TOKEN == null ? "\0" : ROOT_TOKEN,
                    "<root token>") + " failed:\n" + result.getStdout() + result.getStderr());
        }
        return result.getStdout();
    }

    private static ExecResult execResult(String... command) {
        return execResult(CONTAINER, command);
    }

    private static ExecResult execResult(GenericContainer<?> container, String... command) {
        try {
            return container.execInContainer(command);
        } catch (IOException e) {
            throw new IllegalStateException("cannot run " + command[0] + " in the Vault container", e);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new IllegalStateException("interrupted running " + command[0] + " in the Vault container", e);
        }
    }
}
