package com.org.learning.caas.server.keystore;

import static java.nio.charset.StandardCharsets.US_ASCII;

import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import com.org.learning.caas.server.vault.VaultClient;

/**
 * The master key as a Vault Transit key. It never leaves Vault: the material goes in, and Vault's ciphertext comes
 * back, {@code vault:v<version>:<base64>} in ASCII, which is what the database stores. The ciphertext names the
 * version of the key that made it, so after the key is rotated in Vault, older ciphertexts still unwrap.
 */
public final class VaultTransitMasterKey implements MasterKey {

    private static final Pattern CIPHERTEXT = Pattern.compile("vault:v(\\d+):.+");

    private final VaultClient vault;
    private final String key;

    public VaultTransitMasterKey(VaultClient vault, String key) {
        this.vault = vault;
        this.key = key;
    }

    /** The version of the Transit key that wrapped {@code wrapped}. */
    public static int version(byte[] wrapped) {
        Matcher m = CIPHERTEXT.matcher(new String(wrapped, US_ASCII));
        if (!m.matches()) {
            throw new IllegalArgumentException("not a Vault Transit ciphertext");
        }
        return Integer.parseInt(m.group(1));
    }

    @Override
    public String alias() {
        return "vault-transit:" + key;
    }

    @Override
    public byte[] wrap(byte[] material) {
        return vault.encrypt(key, material).getBytes(US_ASCII);
    }

    @Override
    public byte[] unwrap(byte[] wrapped) {
        return vault.decrypt(key, new String(wrapped, US_ASCII));
    }

    /**
     * The newest version of the key. Every ciphertext Transit makes names the version that made it, so wrapping one
     * byte tells, without the permission to read the key itself.
     */
    public int newestVersion() {
        return version(wrap(new byte[1]));
    }

    /** Moves each wrapped material to the newest version of the key, in the same order, without unwrapping it here. */
    public List<byte[]> rewrap(List<byte[]> wrapped) {
        List<String> ciphertexts = wrapped.stream().map(w -> new String(w, US_ASCII)).toList();
        return vault.rewrap(key, ciphertexts).stream().map(c -> c.getBytes(US_ASCII)).toList();
    }
}
