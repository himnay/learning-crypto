package com.org.learning.caas.server.keystore;

import static java.nio.charset.StandardCharsets.US_ASCII;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatCode;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.nio.file.Path;
import java.time.Duration;
import java.time.Instant;
import java.util.Base64;
import java.util.Map;
import java.util.UUID;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.test.context.TestPropertySource;

import com.org.learning.caas.server.config.CaasProperties;
import com.org.learning.caas.server.domain.AliasGenerator;
import com.org.learning.caas.server.domain.Environment;
import com.org.learning.caas.server.domain.KeyProfile;
import com.org.learning.caas.server.domain.KeyRecord;
import com.org.learning.caas.server.persistence.CryptoKeyRepository;
import com.org.learning.caas.server.service.KeyService;
import com.org.learning.caas.server.support.IntegrationTest;
import com.org.learning.caas.server.support.MutableClock;
import com.org.learning.caas.server.support.TestVault;
import com.org.learning.crypto.common.Bytes;
import com.org.learning.crypto.symmetric.aes.kw.AesKeyWrap;

/**
 * The migration reads every key in the database, and other tests insert rows no server could have written, so this
 * class has a database of its own: the property below gives it its own Spring context, and with it its own Postgres
 * container. Each test starts with an empty key table.
 */
@TestPropertySource(properties = "test.own-database=master-key-migration")
class MasterKeyMigrationTest extends IntegrationTest {

    static final Instant BEFORE_VAULT = MutableClock.START.minus(Duration.ofDays(30));

    @TempDir
    Path dir;

    @Autowired
    CryptoKeyRepository keys;

    @Autowired
    VaultTransitMasterKey masterKey;

    @Autowired
    KeyService keyService;

    @Autowired
    AliasGenerator aliases;

    @Autowired
    MasterKeyMigration startupMigration;

    @AfterEach
    void emptyTheKeyTable() {
        jdbc.sql("delete from crypto_key").update();
    }

    MasterKeyMigration migration(Path keystore, String password) {
        return new MasterKeyMigration(keys, masterKey,
                new CaasProperties.LegacyMasterKeyProperties(keystore.toString(), password, "caas-master"));
    }

    /** A key as the server stored it before Vault: its material wrapped with AES Key Wrap under {@code kek}. */
    String insertKeyFromBeforeVault(UUID app, String profile, byte[] kek, byte[] material) {
        return insert(app, profile, AesKeyWrap.wrap(kek, material), "caas-master");
    }

    String insert(UUID app, String profile, byte[] wrapped, String masterKeyAlias) {
        String alias = aliases.next();
        keys.insert(new KeyRecord(alias, app, KeyProfile.fromCode(profile), Environment.DEV, "from before Vault",
                BEFORE_VAULT, BEFORE_VAULT.plus(Duration.ofDays(365)), 1, false, null, null, null, wrapped,
                masterKeyAlias, BEFORE_VAULT, BEFORE_VAULT));
        return alias;
    }

    @Test
    void movesKeysWrappedByTheOldKeystoreUnderVault() throws Exception {
        Path keystore = dir.resolve("master.p12");
        byte[] kek = Pkcs12MasterKeyTest.keystoreAsTheServerWroteIt(keystore, "pw");
        var app = fixtures.registerApp();
        byte[] jwe = Bytes.random(32);
        byte[] hmac = Bytes.random(64);
        String jweAlias = insertKeyFromBeforeVault(app.id(), "JWE-A256KW", kek, jwe);
        String hmacAlias = insertKeyFromBeforeVault(app.id(), "HMAC-SHA512", kek, hmac);

        migration(keystore, "pw").migrate();

        for (var moved : Map.of(jweAlias, jwe, hmacAlias, hmac).entrySet()) {
            KeyRecord key = keys.findByAlias(moved.getKey()).orElseThrow();
            assertThat(key.masterKeyAlias()).isEqualTo("vault-transit:caas-master");
            assertThat(new String(key.wrappedMaterial(), US_ASCII)).startsWith("vault:v");
            assertThat(keyService.material(key)).isEqualTo(moved.getValue());
            assertThat(key.updatedAt()).isEqualTo(BEFORE_VAULT);
        }
        fixtures.encrypt(app, jweAlias, Base64.getEncoder().encodeToString(Bytes.utf8("still works")));
    }

    @Test
    void opensTheOldKeystoreOnlyWhileKeysFromItRemain() {
        assertThatCode(() -> migration(dir.resolve("never-made.p12"), "").migrate()).doesNotThrowAnyException();
    }

    @Test
    void stopsTheStartNamingTheKeystoreWhenOldKeysRemainWithoutIt() throws Exception {
        var app = fixtures.registerApp();
        insertKeyFromBeforeVault(app.id(), "JWE-A256KW", Bytes.random(32), Bytes.random(32));
        assertThatThrownBy(() -> migration(dir.resolve("gone.p12"), "pw").migrate())
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("1 key ").hasMessageContaining("gone.p12")
                .hasMessageContaining("CAAS_MASTER_KEYSTORE");
    }

    @Test
    void stopsTheStartNamingAKeyTheOldKeystoreDidNotWrap() throws Exception {
        Path keystore = dir.resolve("master.p12");
        Pkcs12MasterKeyTest.keystoreAsTheServerWroteIt(keystore, "pw");
        var app = fixtures.registerApp();
        String alias = insertKeyFromBeforeVault(app.id(), "JWE-A256KW", Bytes.random(32), Bytes.random(32));
        assertThatThrownBy(() -> migration(keystore, "pw").migrate())
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining(alias).hasMessageContaining("master.p12");
    }

    @Test
    void rewrapsKeysUnderTheNewestVersionAfterARotation() throws Exception {
        var app = fixtures.registerApp();
        String alias = fixtures.createKey(app.id(), "JWE-A256KW", "DEV", 1);
        KeyRecord before = keys.findByAlias(alias).orElseThrow();
        byte[] material = keyService.material(before);
        TestVault.rotateMasterKey();

        migration(NO_OLD_KEYSTORE, "").migrate();

        KeyRecord after = keys.findByAlias(alias).orElseThrow();
        assertThat(VaultTransitMasterKey.version(after.wrappedMaterial()))
                .isEqualTo(VaultTransitMasterKey.version(before.wrappedMaterial()) + 1);
        assertThat(keyService.material(after)).isEqualTo(material);
        assertThat(after.updatedAt()).isEqualTo(before.updatedAt());
    }

    @Test
    void leavesKeysOnTheNewestVersionAsTheyAre() throws Exception {
        var app = fixtures.registerApp();
        String alias = fixtures.createKey(app.id(), "HMAC-SHA256", "DEV", 1);
        byte[] wrapped = keys.findByAlias(alias).orElseThrow().wrappedMaterial();

        migration(NO_OLD_KEYSTORE, "").migrate();

        assertThat(keys.findByAlias(alias).orElseThrow().wrappedMaterial()).isEqualTo(wrapped);
    }

    @Test
    void stopsTheStartNamingAKeyWhoseVaultCiphertextIsDamaged() throws Exception {
        var app = fixtures.registerApp();
        String alias = insert(app.id(), "JWE-A256KW", Bytes.random(40), masterKey.alias());
        assertThatThrownBy(() -> migration(NO_OLD_KEYSTORE, "").migrate())
                .isInstanceOf(IllegalStateException.class).hasMessageContaining(alias);
    }

    /** The server's own instance, which Spring Boot runs at startup, reads the old keystore's place from the config. */
    @Test
    void theServersMigrationUsesTheConfiguredKeystore() throws Exception {
        var app = fixtures.registerApp();
        insertKeyFromBeforeVault(app.id(), "JWE-A256KW", Bytes.random(32), Bytes.random(32));
        assertThatThrownBy(() -> startupMigration.run(null)).hasMessageContaining(NO_OLD_KEYSTORE.toString());
    }
}
