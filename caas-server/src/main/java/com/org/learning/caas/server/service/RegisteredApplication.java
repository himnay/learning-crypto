package com.org.learning.caas.server.service;

import com.org.learning.caas.server.domain.Application;
import com.org.learning.caas.server.security.ApiKeys;

/** A newly registered application with its API key, which is shown once and never stored. */
public record RegisteredApplication(Application application, String apiKey) {

    /** Never prints the key: only its stored prefix. */
    @Override
    public String toString() {
        return "RegisteredApplication[application=" + application + ", apiKey=" + ApiKeys.prefix(apiKey) + "****]";
    }
}
