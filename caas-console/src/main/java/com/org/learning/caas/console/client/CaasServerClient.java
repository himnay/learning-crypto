package com.org.learning.caas.console.client;

import java.time.Instant;
import java.util.List;
import java.util.UUID;

import com.org.learning.caas.console.client.model.AppSummary;
import com.org.learning.caas.console.client.model.KeyView;
import com.org.learning.caas.console.client.model.RegisteredApp;

/**
 * The caas-server admin API, as the console uses it. An error answer is {@link CaasServerException}; a server that
 * can't be reached is {@link CaasServerUnavailableException}.
 */
public interface CaasServerClient {

    List<AppSummary> listApplications();

    AppSummary getApplication(UUID id);

    RegisteredApp registerApplication(String name, String owner, String description);

    /** Null or blank filters are left out of the query. */
    List<KeyView> listKeys(UUID appId, String environment, String status, String profile);

    KeyView getKey(String alias);

    KeyView createKey(UUID appId, String profile, String environment, int validityYears, String description);

    /** Returns the new key. A null {@code oldKeyExpiresAt} leaves the old key its own expiry. */
    KeyView rotateKey(String alias, int validityYears, Instant oldKeyExpiresAt);

    KeyView disableKey(String alias);

    KeyView enableKey(String alias);
}
