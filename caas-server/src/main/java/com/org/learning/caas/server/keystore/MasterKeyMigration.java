package com.org.learning.caas.server.keystore;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.List;
import java.util.Objects;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.boot.ApplicationArguments;
import org.springframework.boot.ApplicationRunner;
import org.springframework.core.Ordered;

import com.org.learning.caas.server.config.CaasProperties;
import com.org.learning.caas.server.domain.KeyRecord;
import com.org.learning.caas.server.persistence.CryptoKeyRepository;

/**
 * Brings every stored key under the newest version of the Vault master key. Spring Boot runs it at every start, before
 * its other startup tasks (the demo data):
 * <ol>
 * <li>Keys from before Vault, wrapped by the PKCS12 master key, are unwrapped with it and wrapped by Vault. The keystore
 * is opened only while there are such keys, so a fresh install needs no file.</li>
 * <li>Keys wrapped by an older version of the Vault master key, because it was rotated in Vault since, are rewrapped by
 * the newest version inside Vault: their material never reaches the server.</li>
 * </ol>
 * A key's {@code updated_at} stays as it was, since the key and its material are the same.
 */
public class MasterKeyMigration implements ApplicationRunner, Ordered {

    private static final Logger log = LoggerFactory.getLogger(MasterKeyMigration.class);

    private final CryptoKeyRepository keys;
    private final VaultTransitMasterKey masterKey;
    private final CaasProperties.LegacyMasterKeyProperties legacy;

    public MasterKeyMigration(CryptoKeyRepository keys, VaultTransitMasterKey masterKey,
            CaasProperties.LegacyMasterKeyProperties legacy) {
        this.keys = keys;
        this.masterKey = masterKey;
        this.legacy = legacy;
    }

    @Override
    public void run(ApplicationArguments args) {
        migrate();
    }

    @Override
    public int getOrder() {
        return Ordered.HIGHEST_PRECEDENCE;
    }

    public void migrate() {
        moveKeysFromBeforeVault();
        rewrapUnderTheNewestVersion();
    }

    private void moveKeysFromBeforeVault() {
        List<KeyRecord> old = keys.findByMasterKeyAlias(legacy.alias());
        if (old.isEmpty()) {
            return;
        }
        Path file = Path.of(legacy.keystorePath());
        if (!Files.exists(file)) {
            throw new IllegalStateException(count(old.size()) + (old.size() == 1 ? " is" : " are")
                    + " still wrapped by the master key from before Vault, and its keystore " + file + " does not exist."
                    + " Set caas.legacy-master-key.keystore-path (CAAS_MASTER_KEYSTORE) and keystore-password"
                    + " (CAAS_MASTER_KEYSTORE_PASSWORD), so they can move under Vault.");
        }
        var pkcs12 = new Pkcs12MasterKey(file, Objects.requireNonNullElse(legacy.keystorePassword(), ""),
                legacy.alias());
        for (KeyRecord key : old) {
            byte[] material = unwrap(pkcs12, key, file);
            try {
                keys.replaceWrappedMaterial(key.alias(), key.wrappedMaterial(), masterKey.wrap(material),
                        masterKey.alias());
            } finally {
                Arrays.fill(material, (byte) 0);
            }
        }
        log.info("Moved {} from the master key in {} to Vault. The server no longer needs that file.",
                count(old.size()), file);
    }

    private void rewrapUnderTheNewestVersion() {
        List<KeyRecord> wrapped = keys.findByMasterKeyAlias(masterKey.alias());
        if (wrapped.isEmpty()) {
            return;
        }
        int newest = masterKey.newestVersion();
        List<KeyRecord> older = wrapped.stream().filter(key -> version(key) < newest).toList();
        if (older.isEmpty()) {
            return;
        }
        List<byte[]> rewrapped = masterKey.rewrap(older.stream().map(KeyRecord::wrappedMaterial).toList());
        for (int i = 0; i < older.size(); i++) {
            KeyRecord key = older.get(i);
            keys.replaceWrappedMaterial(key.alias(), key.wrappedMaterial(), rewrapped.get(i), masterKey.alias());
        }
        log.info("Rewrapped {} with version {} of the Vault master key", count(older.size()), newest);
    }

    private static byte[] unwrap(Pkcs12MasterKey pkcs12, KeyRecord key, Path file) {
        try {
            return pkcs12.unwrap(key.wrappedMaterial());
        } catch (RuntimeException e) {
            throw new IllegalStateException("key " + key.alias() + " does not unwrap with the master key in " + file
                    + "; is it the keystore the server used before Vault?", e);
        }
    }

    private static int version(KeyRecord key) {
        try {
            return VaultTransitMasterKey.version(key.wrappedMaterial());
        } catch (IllegalArgumentException e) {
            throw new IllegalStateException("key " + key.alias() + " is marked as wrapped by Vault, but its wrapped"
                    + " material is not a Vault ciphertext", e);
        }
    }

    private static String count(int keys) {
        return keys == 1 ? "1 key" : keys + " keys";
    }
}
