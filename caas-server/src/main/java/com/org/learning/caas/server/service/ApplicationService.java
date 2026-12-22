package com.org.learning.caas.server.service;

import java.time.Clock;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.List;
import java.util.Optional;
import java.util.UUID;

import org.springframework.core.env.Environment;
import org.springframework.dao.DuplicateKeyException;
import org.springframework.stereotype.Service;

import com.org.learning.caas.server.dev.DemoData;
import com.org.learning.caas.server.domain.Application;
import com.org.learning.caas.server.error.CaasException;
import com.org.learning.caas.server.error.ErrorCode;
import com.org.learning.caas.server.persistence.ApplicationRepository;
import com.org.learning.caas.server.persistence.CryptoKeyRepository;
import com.org.learning.caas.server.security.ApiKeys;

/** Registers applications, lists them with their key counts, and resolves an API key to its application. */
@Service
public class ApplicationService {

    static final int MAX_NAME_LENGTH = 100;

    private final ApplicationRepository applications;
    private final CryptoKeyRepository keys;
    private final Clock clock;
    private final boolean demoKeyOpens;

    public ApplicationService(ApplicationRepository applications, CryptoKeyRepository keys, Clock clock,
            Environment environment) {
        this.applications = applications;
        this.keys = keys;
        this.clock = clock;
        this.demoKeyOpens = environment.matchesProfiles("dev");
    }

    public RegisteredApplication register(String name, String owner, String description) {
        String trimmed = name == null ? "" : name.strip();
        if (trimmed.isEmpty() || trimmed.length() > MAX_NAME_LENGTH) {
            throw new CaasException(ErrorCode.INVALID_REQUEST,
                    "name is required and must be at most " + MAX_NAME_LENGTH + " characters");
        }
        if (owner == null || owner.isBlank()) {
            throw new CaasException(ErrorCode.INVALID_REQUEST, "owner is required");
        }
        String apiKey = ApiKeys.generate();
        Instant now = now();
        Application app = new Application(UUID.randomUUID(), trimmed, owner.strip(), blankToNull(description),
                ApiKeys.hash(apiKey), ApiKeys.prefix(apiKey), now, now);
        try {
            applications.insert(app);
        } catch (DuplicateKeyException e) {
            throw new CaasException(ErrorCode.CONFLICT, "an application named '" + trimmed + "' already exists");
        }
        return new RegisteredApplication(app, apiKey);
    }

    public List<ApplicationSummary> list() {
        Instant now = now();
        return applications.findAll().stream()
                .map(app -> new ApplicationSummary(app, KeyCounts.of(keys.findByApplication(app.id()), now)))
                .toList();
    }

    public ApplicationSummary get(UUID id) {
        Application app = require(id);
        return new ApplicationSummary(app, KeyCounts.of(keys.findByApplication(id), now()));
    }

    public Application require(UUID id) {
        return applications.findById(id)
                .orElseThrow(() -> new CaasException(ErrorCode.APPLICATION_NOT_FOUND, "no application " + id));
    }

    /**
     * Finds the application an API key belongs to. The dev profile's demo key is printed in the README, and its demo
     * data stays in the database after the profile is switched off, so that key opens nothing outside the dev profile.
     */
    public Optional<Application> authenticate(String apiKey) {
        if (apiKey == null || apiKey.isBlank() || (!demoKeyOpens && apiKey.equals(DemoData.DEMO_API_KEY))) {
            return Optional.empty();
        }
        return applications.findByApiKeyHash(ApiKeys.hash(apiKey));
    }

    /** Postgres keeps microseconds, so timestamps are cut to that before they are stored or returned. */
    private Instant now() {
        return clock.instant().truncatedTo(ChronoUnit.MICROS);
    }

    private static String blankToNull(String value) {
        return value == null || value.isBlank() ? null : value.strip();
    }
}
