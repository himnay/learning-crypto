package com.org.learning.caas.server.keystore;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;

import javax.crypto.SecretKey;

import org.springframework.stereotype.Component;

import com.org.learning.caas.server.config.CaasProperties;
import com.org.learning.crypto.symmetric.SecretKeyStore;
import com.org.learning.crypto.symmetric.aes.AesKeys;
import com.org.learning.crypto.symmetric.aes.kw.AesKeyWrap;

/**
 * The AES-256 master key, kept in a password-protected PKCS12 file. It wraps every key's material with AES Key
 * Wrap before the material reaches the database, so the database alone never holds a usable key. Losing the file
 * or its password makes every stored key unrecoverable.
 */
@Component
public final class MasterKey {

    private final String alias;
    private final byte[] key;

    public MasterKey(CaasProperties properties) {
        CaasProperties.MasterKeyProperties settings = properties.masterKey();
        Path file = Path.of(settings.keystorePath());
        char[] password = settings.keystorePassword().toCharArray();
        try {
            SecretKey secretKey;
            if (Files.exists(file)) {
                secretKey = SecretKeyStore.load(file, password, settings.alias());
            } else if (settings.createIfMissing()) {
                Files.createDirectories(file.toAbsolutePath().getParent());
                secretKey = AesKeys.generate(256);
                SecretKeyStore.save(file, password, settings.alias(), secretKey);
            } else {
                throw new IllegalStateException("the master keystore " + file + " does not exist; provide it, or set"
                        + " caas.master-key.create-if-missing=true to create one (for development only)");
            }
            this.key = secretKey.getEncoded();
        } catch (IOException e) {
            throw new IllegalStateException("cannot create the directory for the master keystore " + file, e);
        } finally {
            Arrays.fill(password, '\0');
        }
        this.alias = settings.alias();
    }

    public String alias() {
        return alias;
    }

    public byte[] wrap(byte[] material) {
        return AesKeyWrap.wrap(key, material);
    }

    public byte[] unwrap(byte[] wrapped) {
        return AesKeyWrap.unwrap(key, wrapped);
    }
}
