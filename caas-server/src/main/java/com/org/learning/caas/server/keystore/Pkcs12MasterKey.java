package com.org.learning.caas.server.keystore;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;

import com.org.learning.crypto.symmetric.SecretKeyStore;
import com.org.learning.crypto.symmetric.aes.kw.AesKeyWrap;

/**
 * The master key from before Vault: an AES-256 key in a password-protected PKCS12 file, used with AES Key Wrap. The
 * server no longer wraps anything with it. {@link MasterKeyMigration} opens it only while the database still has keys
 * it wrapped, to move them under Vault.
 */
public final class Pkcs12MasterKey implements MasterKey {

    private final String alias;
    private final byte[] key;

    /** Opens an existing keystore; it never creates one. */
    public Pkcs12MasterKey(Path file, String password, String alias) {
        if (!Files.exists(file)) {
            throw new IllegalStateException("the PKCS12 master keystore " + file + " does not exist");
        }
        char[] chars = password.toCharArray();
        try {
            this.key = SecretKeyStore.load(file, chars, alias).getEncoded();
        } finally {
            Arrays.fill(chars, '\0');
        }
        this.alias = alias;
    }

    @Override
    public String alias() {
        return alias;
    }

    @Override
    public byte[] wrap(byte[] material) {
        return AesKeyWrap.wrap(key, material);
    }

    @Override
    public byte[] unwrap(byte[] wrapped) {
        return AesKeyWrap.unwrap(key, wrapped);
    }
}
