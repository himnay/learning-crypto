package com.org.learning.caas.console.support;

import java.net.ConnectException;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.StringJoiner;
import java.util.UUID;

import com.org.learning.caas.console.client.CaasServerClient;
import com.org.learning.caas.console.client.CaasServerException;
import com.org.learning.caas.console.client.CaasServerUnavailableException;
import com.org.learning.caas.console.client.model.AppSummary;
import com.org.learning.caas.console.client.model.KeyCounts;
import com.org.learning.caas.console.client.model.KeyView;
import com.org.learning.caas.console.client.model.RegisteredApp;

/**
 * An in-memory CaaS server for page tests. Every call is recorded in {@link #calls} as {@code name|arg|arg...}
 * (each argument through {@code String.valueOf}). {@link #failNext} is thrown, then cleared, by the next call that
 * changes something (register, create, rotate, disable, enable), the way the server refuses an action; reads still
 * answer. {@link #unavailable} makes every call fail as if the server were down.
 */
public final class FakeCaasServerClient implements CaasServerClient {

    public static final UUID APP_ID = UUID.fromString("3f2b6c1e-0000-4000-8000-000000000001");
    public static final String NEW_API_KEY = "caas_" + "K".repeat(43);
    public static final String CREATED_ALIAS = "20261209120000001";
    public static final String ROTATED_ALIAS = "20261209120000002";
    /** The fixed clock's instant; everything the fake creates is stamped with it. */
    public static final Instant NOW = Instant.parse("2026-12-09T12:00:00Z");

    public static final AppSummary PAYMENTS = new AppSummary(APP_ID, "payments-service", "team-payments",
            "Card payments and refunds", "caas_Ab3dE9x", new KeyCounts(2, 1, 0, 0, 1),
            Instant.parse("2026-12-09T09:00:00Z"));
    public static final KeyView ACTIVE_KEY = new KeyView("20261209171050847", APP_ID, "JWE-A256KW", "AES 256",
            List.of("ENCRYPT", "DECRYPT"), "ACTIVE", false, "PROD", "Card numbers",
            Instant.parse("2026-12-09T17:10:50.847Z"), Instant.parse("2028-12-09T17:10:50.847Z"), 2,
            "20250115093011422", null, null,
            Instant.parse("2026-12-09T17:10:50.847Z"), Instant.parse("2026-12-09T17:10:50.847Z"));
    public static final KeyView GRACE_KEY = new KeyView("20250115093011422", APP_ID, "JWE-A256KW", "AES 256",
            List.of("ENCRYPT", "DECRYPT"), "GRACE", false, "PROD", "Card numbers",
            Instant.parse("2025-01-15T09:30:11.422Z"), Instant.parse("2027-01-15T09:30:11.422Z"), 2,
            null, "20261209171050847", Instant.parse("2026-12-09T17:10:50.847Z"),
            Instant.parse("2025-01-15T09:30:11.422Z"), Instant.parse("2026-12-09T17:10:50.847Z"));
    public static final KeyView DUE_KEY = new KeyView("20260301080000000", APP_ID, "HMAC-SHA256", "HMAC 256",
            List.of("SIGN", "VERIFY"), "ACTIVE", true, "SIT", "Webhook signatures",
            Instant.parse("2026-03-01T08:00:00Z"), Instant.parse("2027-03-01T08:00:00Z"), 1,
            null, null, null, Instant.parse("2026-03-01T08:00:00Z"), Instant.parse("2026-03-01T08:00:00Z"));

    public final Map<UUID, AppSummary> apps = new LinkedHashMap<>();
    public final Map<String, KeyView> keys = new LinkedHashMap<>();
    public final List<String> calls = new ArrayList<>();
    public RuntimeException failNext;
    public boolean unavailable;

    public FakeCaasServerClient() {
        reset();
    }

    public void reset() {
        apps.clear();
        keys.clear();
        calls.clear();
        failNext = null;
        unavailable = false;
        apps.put(APP_ID, PAYMENTS);
        for (KeyView key : List.of(ACTIVE_KEY, GRACE_KEY, DUE_KEY)) {
            keys.put(key.alias(), key);
        }
    }

    @Override
    public List<AppSummary> listApplications() {
        called("listApplications");
        return new ArrayList<>(apps.values());
    }

    @Override
    public AppSummary getApplication(UUID id) {
        called("getApplication", id);
        return requireApp(id);
    }

    @Override
    public RegisteredApp registerApplication(String name, String owner, String description) {
        changing("registerApplication", name, owner, description);
        UUID id = UUID.randomUUID();
        String prefix = NEW_API_KEY.substring(0, 12);
        apps.put(id, new AppSummary(id, name, owner, description, prefix, new KeyCounts(0, 0, 0, 0, 0), NOW));
        return new RegisteredApp(id, name, owner, description, NEW_API_KEY, prefix, NOW);
    }

    /** Like the server: most recently changed first. */
    @Override
    public List<KeyView> listKeys(UUID appId, String environment, String status, String profile) {
        called("listKeys", appId, environment, status, profile);
        requireApp(appId);
        return keys.values().stream()
                .filter(key -> key.applicationId().equals(appId))
                .filter(key -> blank(environment) || key.environment().equals(environment))
                .filter(key -> blank(status) || key.status().equals(status))
                .filter(key -> blank(profile) || key.profile().equals(profile))
                .sorted(Comparator.comparing(KeyView::updatedAt).thenComparing(KeyView::alias).reversed())
                .toList();
    }

    @Override
    public KeyView getKey(String alias) {
        called("getKey", alias);
        return requireKey(alias);
    }

    @Override
    public KeyView createKey(UUID appId, String profile, String environment, int validityYears, String description) {
        changing("createKey", appId, profile, environment, validityYears, description);
        requireApp(appId);
        KeyView key = new KeyView(CREATED_ALIAS, appId, profile, formatOf(profile), usageOf(profile), "ACTIVE", false,
                environment, description, NOW, plusYears(NOW, validityYears), validityYears, null, null, null, NOW,
                NOW);
        keys.put(key.alias(), key);
        return key;
    }

    @Override
    public KeyView rotateKey(String alias, int validityYears, Instant oldKeyExpiresAt) {
        changing("rotateKey", alias, validityYears, oldKeyExpiresAt);
        KeyView old = requireKey(alias);
        KeyView fresh = new KeyView(ROTATED_ALIAS, old.applicationId(), old.profile(), old.format(), old.usage(),
                "ACTIVE", false, old.environment(), old.description(), NOW, plusYears(NOW, validityYears),
                validityYears, alias, null, null, NOW, NOW);
        keys.put(alias, new KeyView(old.alias(), old.applicationId(), old.profile(), old.format(), old.usage(), "GRACE",
                false, old.environment(), old.description(), old.effectiveAt(),
                oldKeyExpiresAt == null ? old.expiresAt() : oldKeyExpiresAt, old.validityYears(),
                old.rotatedFrom(), fresh.alias(), NOW, old.createdAt(), NOW));
        keys.put(fresh.alias(), fresh);
        return fresh;
    }

    @Override
    public KeyView disableKey(String alias) {
        changing("disableKey", alias);
        return withStatus(requireKey(alias), "DISABLED");
    }

    @Override
    public KeyView enableKey(String alias) {
        changing("enableKey", alias);
        KeyView key = requireKey(alias);
        return withStatus(key, key.rotatedTo() == null ? "ACTIVE" : "GRACE");
    }

    private void called(String name, Object... args) {
        StringJoiner call = new StringJoiner("|").add(name);
        for (Object arg : args) {
            call.add(String.valueOf(arg));
        }
        calls.add(call.toString());
        if (unavailable) {
            throw new CaasServerUnavailableException("the CaaS server can't be reached: connection refused",
                    new ConnectException("connection refused"));
        }
    }

    private void changing(String name, Object... args) {
        called(name, args);
        if (failNext != null) {
            RuntimeException failure = failNext;
            failNext = null;
            throw failure;
        }
    }

    private AppSummary requireApp(UUID id) {
        AppSummary app = apps.get(id);
        if (app == null) {
            throw new CaasServerException(404, "APPLICATION_NOT_FOUND", "no application " + id);
        }
        return app;
    }

    private KeyView requireKey(String alias) {
        KeyView key = keys.get(alias);
        if (key == null) {
            throw new CaasServerException(404, "KEY_NOT_FOUND", "no key " + alias);
        }
        return key;
    }

    private KeyView withStatus(KeyView key, String status) {
        KeyView changed = new KeyView(key.alias(), key.applicationId(), key.profile(), key.format(), key.usage(),
                status, key.rotationDue(), key.environment(), key.description(), key.effectiveAt(), key.expiresAt(),
                key.validityYears(), key.rotatedFrom(), key.rotatedTo(), key.rotatedAt(), key.createdAt(), NOW);
        keys.put(key.alias(), changed);
        return changed;
    }

    private static String formatOf(String profile) {
        return switch (profile) {
            case "JWE-A128KW" -> "AES 128";
            case "JWE-A256KW", "AES256-KW" -> "AES 256";
            default -> "HMAC " + profile.substring("HMAC-SHA".length());
        };
    }

    private static List<String> usageOf(String profile) {
        if (profile.startsWith("JWE-")) {
            return List.of("ENCRYPT", "DECRYPT");
        }
        return profile.startsWith("HMAC-") ? List.of("SIGN", "VERIFY") : List.of("WRAP_KEY", "UNWRAP_KEY");
    }

    private static Instant plusYears(Instant instant, int years) {
        return instant.atOffset(ZoneOffset.UTC).plusYears(years).toInstant();
    }

    private static boolean blank(String value) {
        return value == null || value.isBlank();
    }
}
