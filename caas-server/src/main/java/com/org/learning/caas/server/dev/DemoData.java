package com.org.learning.caas.server.dev;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.time.temporal.ChronoUnit;
import java.util.UUID;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.boot.ApplicationArguments;
import org.springframework.boot.ApplicationRunner;
import org.springframework.context.annotation.Profile;
import org.springframework.stereotype.Component;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.support.TransactionTemplate;

import com.org.learning.caas.server.domain.AliasGenerator;
import com.org.learning.caas.server.domain.Application;
import com.org.learning.caas.server.keystore.MasterKey;
import com.org.learning.caas.server.persistence.ApplicationRepository;
import com.org.learning.caas.server.persistence.CryptoKeyRepository;
import com.org.learning.caas.server.security.ApiKeys;
import com.org.learning.caas.server.service.ApplicationService;
import com.org.learning.caas.server.service.KeyService;

/**
 * Demo data for a developer's machine: two applications and eleven keys, so a fresh database opens on a full Key
 * inventory. It runs only under the dev profile, and only while there are no applications at all, so it never adds
 * to a database that is in use.
 *
 * <p>The keys are made by {@link KeyService}, so their material is wrapped under this machine's master key and they
 * work like any other key; rows written in SQL could not be. Each key is made by a service whose clock reads the
 * key's own date, spread over the last six weeks, so its alias, effective date and expiry agree.
 */
@Component
@Profile("dev")
public class DemoData implements ApplicationRunner {

    /**
     * trading-partner's API key. Like the dev profile's admin key it is well known, so only a local dev server may have
     * it. It is never logged.
     */
    public static final String DEMO_API_KEY = "caas_dev-demo-key";

    private static final Logger log = LoggerFactory.getLogger(DemoData.class);

    private final ApplicationService applicationService;
    private final ApplicationRepository applications;
    private final CryptoKeyRepository keys;
    private final MasterKey masterKey;
    private final Clock clock;
    private final PlatformTransactionManager transactionManager;

    public DemoData(ApplicationService applicationService, ApplicationRepository applications,
            CryptoKeyRepository keys, MasterKey masterKey, Clock clock, PlatformTransactionManager transactionManager) {
        this.applicationService = applicationService;
        this.applications = applications;
        this.keys = keys;
        this.masterKey = masterKey;
        this.clock = clock;
        this.transactionManager = transactionManager;
    }

    /** All or nothing: if anything fails, the database stays empty and the next start tries again. */
    @Override
    public void run(ApplicationArguments args) {
        if (!applicationService.list().isEmpty()) {
            log.info("Demo data skipped: the database already has applications");
            return;
        }
        new TransactionTemplate(transactionManager).executeWithoutResult(status -> create());
        log.info("Demo data created: demo-orders with 2 keys and trading-partner with 9 keys");
    }

    private void create() {
        Instant now = clock.instant().truncatedTo(ChronoUnit.MILLIS);
        UUID orders = register("demo-orders", "Orders team", ApiKeys.generate(), daysBefore(now, 45));
        key(orders, "JWE-A256KW", "PROD", 2, "Order history", daysBefore(now, 44));
        key(orders, "HMAC-SHA256", "PROD", 1, "Order webhooks", daysBefore(now, 43));

        UUID payments = register("trading-partner", "global-information-security", DEMO_API_KEY, daysBefore(now, 42));
        key(payments, "JWE-A256KW", "PROD", 2, "Card numbers", daysBefore(now, 41));
        key(payments, "JWE-A256KW", "UAT", 1, "Card numbers", daysBefore(now, 37));
        key(payments, "JWE-A128KW", "SIT", 1, "Customer emails", daysBefore(now, 33));
        key(payments, "HMAC-SHA256", "PROD", 2, "Payment webhooks", daysBefore(now, 29));
        String rotated = key(payments, "JWE-A256KW", "DEV", 1, "Card numbers", daysBefore(now, 24));
        on(daysBefore(now, 9)).rotate(rotated, null, null);
        key(payments, "AES256-KW", "PROD", 2, "Statement data keys", daysBefore(now, 18));
        key(payments, "HMAC-SHA512", "UAT", 1, "Settlement files", daysBefore(now, 13));
        String disabled = key(payments, "JWE-A128KW", "DEV", 1, "Refund notes", daysBefore(now, 6));
        on(daysBefore(now, 2)).disable(disabled);
    }

    private UUID register(String name, String owner, String apiKey, Instant at) {
        Application app = new Application(UUID.randomUUID(), name, owner, "Demo data from the dev profile",
                ApiKeys.hash(apiKey), ApiKeys.prefix(apiKey), at, at);
        applications.insert(app);
        return app.id();
    }

    private String key(UUID appId, String profile, String environment, int validityYears, String description,
            Instant at) {
        return on(at).create(appId, profile, environment, validityYears, description).alias();
    }

    /** A key service whose clock stands still at {@code at}, so what it makes or changes carries that date. */
    private KeyService on(Instant at) {
        Clock then = Clock.fixed(at, ZoneOffset.UTC);
        return new KeyService(keys, applicationService, masterKey, new AliasGenerator(then), then,
                transactionManager);
    }

    /** {@code days} days back, and a little earlier in the day the further back, so no two times of day match. */
    private static Instant daysBefore(Instant now, int days) {
        return now.minus(Duration.ofDays(days).plusMinutes(23L * days));
    }
}
