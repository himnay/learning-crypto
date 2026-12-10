package com.org.learning.caas.console;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.boot.context.properties.ConfigurationPropertiesScan;

/**
 * The CaaS admin console. It talks only to the caas-server admin API, with the admin key; it holds no key material
 * and has no database.
 */
@SpringBootApplication
@ConfigurationPropertiesScan
public class CaasConsoleApplication {

    public static void main(String[] args) {
        SpringApplication.run(CaasConsoleApplication.class, args);
    }
}
