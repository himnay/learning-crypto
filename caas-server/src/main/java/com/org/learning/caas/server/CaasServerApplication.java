package com.org.learning.caas.server;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.boot.context.properties.ConfigurationPropertiesScan;

@SpringBootApplication
@ConfigurationPropertiesScan
public class CaasServerApplication {

    static void main(String[] args) {
        SpringApplication.run(CaasServerApplication.class, args);
    }
}
