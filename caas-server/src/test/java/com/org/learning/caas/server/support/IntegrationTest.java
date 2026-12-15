package com.org.learning.caas.server.support;

import java.nio.file.Path;
import java.util.UUID;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.context.annotation.Import;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.web.servlet.MockMvc;

/**
 * Base class of every integration test. All subclasses share one Spring context, one Postgres container and the one
 * {@link TestVault}, so tests never assume empty tables: each registers its own applications, with random names. The
 * server signs in to Vault with the login vault/init.sh gives it, and reads the admin key from there.
 */
@SpringBootTest
@AutoConfigureMockMvc
@Import({TestcontainersConfig.class, TestClockConfig.class})
public abstract class IntegrationTest {

    public static final String ADMIN_KEY = TestVault.ADMIN_API_KEY;

    /**
     * The keystore of the master key from before Vault. The test database has no keys from back then, so the server
     * never opens it, and it never exists: a test that needs one makes its own.
     */
    public static final Path NO_OLD_KEYSTORE =
            Path.of(System.getProperty("java.io.tmpdir"), "caas-test-" + UUID.randomUUID(), "master.p12");

    @Autowired
    protected MockMvc mvc;

    @Autowired
    protected MutableClock clock;

    @Autowired
    protected JdbcClient jdbc;

    protected ApiFixtures fixtures;

    @DynamicPropertySource
    static void caasProperties(DynamicPropertyRegistry registry) {
        registry.add("caas.vault.address", TestVault::address);
        registry.add("caas.vault.role-id", () -> TestVault.ROLE_ID);
        registry.add("caas.vault.secret-id", () -> TestVault.SECRET_ID);
        registry.add("caas.legacy-master-key.keystore-path", NO_OLD_KEYSTORE::toString);
    }

    @BeforeEach
    void createFixtures() {
        fixtures = new ApiFixtures(mvc);
    }

    @AfterEach
    void resetClock() {
        clock.reset();
    }
}
