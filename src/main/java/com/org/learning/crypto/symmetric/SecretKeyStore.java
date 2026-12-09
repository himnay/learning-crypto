package com.org.learning.crypto.symmetric;

import com.org.learning.crypto.common.CryptoException;

import javax.crypto.SecretKey;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.KeyStore;

/**
 * Keeps symmetric keys in a PKCS#12 keystore file, the JDK's default keystore type since Java 9.
 *
 * <ul>
 *   <li><b>PKCS12</b>: stores secret keys, private keys and certificates. Current JDKs protect entries with PBES2
 *       (PBKDF2 + AES-256) and check integrity with HMAC-SHA256. Use it.</li>
 *   <li><b>JCEKS</b>: legacy Java-only format that protects keys with the weak PBEWithMD5AndTripleDES.</li>
 *   <li><b>JKS</b>: cannot hold secret keys at all, only private keys and certificates.</li>
 * </ul>
 * A keystore password only slows down whoever copies the file. For production keys prefer a KMS or HSM, where the
 * key never leaves the device and you call it to encrypt or unwrap.
 */
public final class SecretKeyStore {

    private static final String TYPE = "PKCS12";

    private SecretKeyStore() {
    }

    /** Adds (or replaces) {@code key} under {@code alias}, creating the file if it does not exist. */
    public static void save(Path file, char[] password, String alias, SecretKey key) {
        try {
            KeyStore store = open(file, password);
            store.setEntry(alias, new KeyStore.SecretKeyEntry(key), new KeyStore.PasswordProtection(password));
            try (OutputStream out = Files.newOutputStream(file)) {
                store.store(out, password);
            }
        } catch (GeneralSecurityException | IOException e) {
            throw new CryptoException("could not save key '" + alias + "' to " + file, e);
        }
    }

    public static SecretKey load(Path file, char[] password, String alias) {
        try {
            KeyStore store = open(file, password);
            KeyStore.Entry entry = store.getEntry(alias, new KeyStore.PasswordProtection(password));
            if (!(entry instanceof KeyStore.SecretKeyEntry secretKeyEntry)) {
                throw new CryptoException("no secret key under alias '" + alias + "' in " + file);
            }
            return secretKeyEntry.getSecretKey();
        } catch (GeneralSecurityException | IOException e) {
            throw new CryptoException("could not load key '" + alias + "' from " + file, e);
        }
    }

    private static KeyStore open(Path file, char[] password) throws GeneralSecurityException, IOException {
        KeyStore store = KeyStore.getInstance(TYPE);
        if (Files.exists(file)) {
            try (InputStream in = Files.newInputStream(file)) {
                store.load(in, password);
            }
        } else {
            store.load(null, password); // a new, empty keystore
        }
        return store;
    }
}
