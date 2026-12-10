package com.org.learning.caas.console.support;

import org.junit.jupiter.api.BeforeEach;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.context.annotation.Import;
import org.springframework.test.web.servlet.MockMvc;

/** Base class for console page tests: the whole console, a fake CaaS server and a fixed clock. */
@SpringBootTest(properties = {"caas.console.server-base-url=http://caas.test",
        "caas.console.admin-api-key=console-admin-secret"})
@AutoConfigureMockMvc
@Import(ConsoleTestConfig.class)
public abstract class ConsolePageTest {

    @Autowired
    protected MockMvc mvc;

    @Autowired
    protected FakeCaasServerClient caas;

    @BeforeEach
    void resetFakeServer() {
        caas.reset();
    }
}
