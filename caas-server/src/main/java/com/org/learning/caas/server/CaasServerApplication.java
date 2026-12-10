package com.org.learning.caas.server;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.boot.context.properties.ConfigurationPropertiesScan;

@SpringBootApplication
@ConfigurationPropertiesScan
public class CaasServerApplication {

    public static void main(String[] args) {
        SpringApplication.run(CaasServerApplication.class, args);
    }
}
