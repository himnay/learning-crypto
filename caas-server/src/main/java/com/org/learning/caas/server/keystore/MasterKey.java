package com.org.learning.caas.server.keystore;

/**
 * The key that wraps every key's material before the material reaches the database, so the database alone never
 * holds a usable key. Each stored key records the {@link #alias()} of the master key that wrapped it.
 *
 * <p>The live one is {@link VaultTransitMasterKey}. {@link Pkcs12MasterKey} is the one from before Vault, kept only to
 * move the keys it wrapped under Vault (see {@link MasterKeyMigration}).
 */
public interface MasterKey {

    /** Stored with each key this master key wraps, in {@code crypto_key.master_key_alias}. */
    String alias();

    byte[] wrap(byte[] material);

    byte[] unwrap(byte[] wrapped);
}
