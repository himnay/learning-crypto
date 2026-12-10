package com.org.learning.caas.server.support;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.file.Files;
import java.nio.file.Path;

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
 * Base class of every integration test. All subclasses share one Spring context and one Postgres container, so
 * tests never assume empty tables: each registers its own applications, with random names.
 */
@SpringBootTest
@AutoConfigureMockMvc
@Import({TestcontainersConfig.class, TestClockConfig.class})
public abstract class IntegrationTest {

    public static final String ADMIN_KEY = "test-admin-key";

    private static final Path KEYSTORE = temporaryKeystore();

    @Autowired
    protected MockMvc mvc;

    @Autowired
    protected MutableClock clock;

    @Autowired
    protected JdbcClient jdbc;

    protected ApiFixtures fixtures;

    @DynamicPropertySource
    static void caasProperties(DynamicPropertyRegistry registry) {
        registry.add("caas.admin-api-key", () -> ADMIN_KEY);
        registry.add("caas.master-key.keystore-path", KEYSTORE::toString);
        registry.add("caas.master-key.keystore-password", () -> "test-password");
        registry.add("caas.master-key.create-if-missing", () -> "true");
    }

    @BeforeEach
    void createFixtures() {
        fixtures = new ApiFixtures(mvc);
    }

    @AfterEach
    void resetClock() {
        clock.reset();
    }

    private static Path temporaryKeystore() {
        try {
            Path dir = Files.createTempDirectory("caas-test-");
            Path file = dir.resolve("master.p12");
            dir.toFile().deleteOnExit();
            file.toFile().deleteOnExit(); // registered last, so deleted before its directory
            return file;
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }
}
