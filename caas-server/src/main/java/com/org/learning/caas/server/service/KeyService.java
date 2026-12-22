package com.org.learning.caas.server.service;

import java.time.Clock;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.Arrays;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.function.Supplier;

import org.springframework.dao.DuplicateKeyException;
import org.springframework.stereotype.Service;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.support.TransactionTemplate;

import com.org.learning.caas.server.domain.AliasGenerator;
import com.org.learning.caas.server.domain.Environment;
import com.org.learning.caas.server.domain.KeyLifecycle;
import com.org.learning.caas.server.domain.KeyProfile;
import com.org.learning.caas.server.domain.KeyRecord;
import com.org.learning.caas.server.domain.KeyStatus;
import com.org.learning.caas.server.error.CaasException;
import com.org.learning.caas.server.error.ErrorCode;
import com.org.learning.caas.server.keystore.MasterKey;
import com.org.learning.caas.server.persistence.CryptoKeyRepository;
import com.org.learning.crypto.common.Bytes;

/**
 * The key inventory: creating, listing and reading keys, rotation, and disabling or enabling them. Key material is
 * generated here, wrapped under the master key straight away, and unwrapped only for a cryptographic operation.
 */
@Service
public class KeyService {

    /** How many fresh aliases to try when another server instance has already used one. */
    static final int MAX_ALIAS_ATTEMPTS = 5;

    private final CryptoKeyRepository keys;
    private final ApplicationService applications;
    private final MasterKey masterKey;
    private final AliasGenerator aliases;
    private final Clock clock;
    private final TransactionTemplate transactions;

    public KeyService(CryptoKeyRepository keys, ApplicationService applications, MasterKey masterKey,
            AliasGenerator aliases, Clock clock, PlatformTransactionManager transactionManager) {
        this.keys = keys;
        this.applications = applications;
        this.masterKey = masterKey;
        this.aliases = aliases;
        this.clock = clock;
        this.transactions = new TransactionTemplate(transactionManager);
    }

    public KeyRecord create(UUID applicationId, String profileCode, String environmentName, Integer validityYears,
            String description) {
        UUID owner = applications.require(applicationId).id();
        KeyProfile profile = KeyProfile.fromCode(profileCode);
        Environment environment = Environment.fromName(environmentName);
        int validity = requireValidity(validityYears);
        String text = blankToNull(description);
        Instant now = now();
        return withFreshAlias(() -> {
            KeyRecord key = newKey(aliases.next(), owner, profile, environment, text, now, validity, null);
            keys.insert(key);
            return key;
        });
    }

    /** Blank filters are ignored; an unknown value is {@code INVALID_REQUEST}. Most recently changed first. */
    public List<KeyRecord> list(UUID applicationId, String environment, String status, String profile) {
        applications.require(applicationId);
        Environment wantedEnvironment = isBlank(environment) ? null : Environment.fromName(environment);
        KeyStatus wantedStatus = isBlank(status) ? null : statusFromName(status);
        KeyProfile wantedProfile = isBlank(profile) ? null : KeyProfile.fromCode(profile);
        Instant now = now();
        return keys.findByApplication(applicationId).stream()
                .filter(key -> wantedEnvironment == null || key.environment() == wantedEnvironment)
                .filter(key -> wantedStatus == null || KeyLifecycle.statusOf(key, now) == wantedStatus)
                .filter(key -> wantedProfile == null || key.profile() == wantedProfile)
                .toList();
    }

    public KeyRecord get(String alias) {
        return keys.findByAlias(alias).orElseThrow(() -> keyNotFound(alias));
    }

    /**
     * Creates the successor of an Active key and puts the old key in Grace, in one transaction. The old key keeps
     * its own expiry, unless {@code oldKeyExpiresAt} brings it forward; it can't be put back later. If two rotations
     * race, {@code markRotated} lets exactly one win; the other rolls back its new key and gets {@code CONFLICT}.
     */
    public KeyRecord rotate(String alias, Integer validityYears, Instant oldKeyExpiresAt) {
        return withFreshAlias(() -> transactions.execute(status -> rotateOnce(alias, validityYears, oldKeyExpiresAt)));
    }

    public KeyRecord disable(String alias) {
        return setDisabled(alias, true);
    }

    public KeyRecord enable(String alias) {
        return setDisabled(alias, false);
    }

    /** Follows {@code rotatedTo} from {@code alias} to the newest key of its chain. */
    public String chainHead(String alias) {
        KeyRecord key = get(alias);
        Set<String> seen = new HashSet<>();
        while (key.rotatedTo() != null && seen.add(key.alias())) {
            key = get(key.rotatedTo());
        }
        return key.alias();
    }

    /** The key's plain material. The caller zeroes it once the operation is done. */
    public byte[] material(KeyRecord key) {
        if (!masterKey.alias().equals(key.masterKeyAlias())) {
            throw new IllegalStateException("key " + key.alias() + " is wrapped by the master key "
                    + key.masterKeyAlias() + ", not " + masterKey.alias() + "; the server moves such keys when it starts");
        }
        return masterKey.unwrap(key.wrappedMaterial());
    }

    public Instant now() {
        return clock.instant().truncatedTo(ChronoUnit.MILLIS);
    }

    /** The one answer for a key that doesn't exist or isn't the caller's, so neither can be told apart. */
    public static CaasException keyNotFound(String alias) {
        return new CaasException(ErrorCode.KEY_NOT_FOUND, "no key " + alias);
    }

    private KeyRecord rotateOnce(String alias, Integer validityYears, Instant oldKeyExpiresAt) {
        KeyRecord old = get(alias);
        Instant now = now();
        switch (KeyLifecycle.statusOf(old, now)) {
            case ACTIVE -> {
            }
            case GRACE -> throw new CaasException(ErrorCode.CONFLICT,
                    "key " + alias + " was already rotated to " + old.rotatedTo(), Map.of("rotatedTo", old.rotatedTo()));
            case DISABLED -> throw new CaasException(ErrorCode.KEY_DISABLED, "key " + alias + " is disabled");
            case EXPIRED -> throw new CaasException(ErrorCode.KEY_EXPIRED, "key " + alias + " has expired");
        }
        int validity = validityYears == null ? old.validityYears() : requireValidity(validityYears);
        Instant graceEnd = graceEnd(old, oldKeyExpiresAt, now);
        KeyRecord fresh = newKey(aliases.next(), old.applicationId(), old.profile(), old.environment(),
                old.description(), now, validity, old.alias());
        keys.insert(fresh);
        if (!keys.markRotated(old.alias(), fresh.alias(), graceEnd, now)) {
            throw new CaasException(ErrorCode.CONFLICT, "key " + alias + " was rotated by another request");
        }
        return fresh;
    }

    /** When the old key stops: its own expiry, or the earlier time asked for. Never in the past, never later. */
    private static Instant graceEnd(KeyRecord old, Instant requested, Instant now) {
        if (requested == null) {
            return old.expiresAt();
        }
        Instant end = requested.truncatedTo(ChronoUnit.MILLIS);
        if (!end.isAfter(now)) {
            throw new CaasException(ErrorCode.INVALID_REQUEST, "oldKeyExpiresAt must be in the future");
        }
        if (end.isAfter(old.expiresAt())) {
            throw new CaasException(ErrorCode.INVALID_REQUEST,
                    "oldKeyExpiresAt must not be after the key's own expiry, " + old.expiresAt());
        }
        return end;
    }

    private KeyRecord setDisabled(String alias, boolean disabled) {
        get(alias);
        keys.setDisabled(alias, disabled, now());
        return get(alias);
    }

    private KeyRecord newKey(String alias, UUID applicationId, KeyProfile profile, Environment environment,
            String description, Instant now, int validityYears, String rotatedFrom) {
        byte[] material = Bytes.random(profile.materialLength());
        try {
            return new KeyRecord(alias, applicationId, profile, environment, description, now,
                    KeyLifecycle.expiryFor(now, validityYears), validityYears, false, rotatedFrom, null, null,
                    masterKey.wrap(material), masterKey.alias(), now, now);
        } finally {
            Arrays.fill(material, (byte) 0);
        }
    }

    /**
     * Aliases come from the clock, so two server instances can produce the same one in the same millisecond. The
     * database refuses the second; each retry runs the whole attempt again, in a fresh transaction where there is
     * one, with the generator's next alias.
     */
    private static KeyRecord withFreshAlias(Supplier<KeyRecord> attempt) {
        for (int i = 1; ; i++) {
            try {
                return attempt.get();
            } catch (DuplicateKeyException e) {
                if (i == MAX_ALIAS_ATTEMPTS) {
                    throw new CaasException(ErrorCode.CONFLICT, "could not allocate a unique alias; try again");
                }
            }
        }
    }

    private static int requireValidity(Integer validityYears) {
        if (validityYears == null || (validityYears != 1 && validityYears != 2)) {
            throw new CaasException(ErrorCode.INVALID_REQUEST, "validityYears must be 1 or 2");
        }
        return validityYears;
    }

    private static KeyStatus statusFromName(String name) {
        for (KeyStatus status : KeyStatus.values()) {
            if (status.name().equals(name)) {
                return status;
            }
        }
        throw new CaasException(ErrorCode.INVALID_REQUEST, "status must be one of ACTIVE, GRACE, EXPIRED, DISABLED");
    }

    private static boolean isBlank(String value) {
        return value == null || value.isBlank();
    }

    private static String blankToNull(String value) {
        return isBlank(value) ? null : value.strip();
    }
}
