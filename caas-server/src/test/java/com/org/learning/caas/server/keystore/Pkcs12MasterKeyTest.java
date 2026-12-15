package com.org.learning.caas.server.keystore;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.nio.file.Path;

import javax.crypto.SecretKey;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import com.org.learning.crypto.common.Bytes;
import com.org.learning.crypto.symmetric.SecretKeyStore;
import com.org.learning.crypto.symmetric.aes.AesKeys;
import com.org.learning.crypto.symmetric.aes.kw.AesKeyWrap;

/** The PKCS12 master key from before Vault, read now only so the keys it wrapped can move under Vault. */
class Pkcs12MasterKeyTest {

    @TempDir
    Path dir;

    /** What the server kept before Vault: an AES-256 key in a PKCS12 file. Returns the key, for AES Key Wrap. */
    static byte[] keystoreAsTheServerWroteIt(Path file, String password) {
        SecretKey key = AesKeys.generate(256);
        SecretKeyStore.save(file, password.toCharArray(), "caas-master", key);
        return key.getEncoded();
    }

    @Test
    void unwrapsWhatTheServerWrappedBeforeVault() {
        Path file = dir.resolve("master.p12");
        byte[] kek = keystoreAsTheServerWroteIt(file, "pw");
        var masterKey = new Pkcs12MasterKey(file, "pw", "caas-master");
        for (int n : new int[] {16, 32, 48, 64}) {
            byte[] material = Bytes.random(n);
            assertThat(masterKey.unwrap(AesKeyWrap.wrap(kek, material))).isEqualTo(material);
        }
    }

    @Test
    void wrapsAsTheServerDidBeforeVault() {
        Path file = dir.resolve("master.p12");
        byte[] kek = keystoreAsTheServerWroteIt(file, "pw");
        byte[] material = Bytes.random(32);
        byte[] wrapped = new Pkcs12MasterKey(file, "pw", "caas-master").wrap(material);
        assertThat(wrapped).hasSize(40);
        assertThat(AesKeyWrap.unwrap(kek, wrapped)).isEqualTo(material);
    }

    @Test
    void failsNamingTheFileWhenItIsMissing() {
        assertThatThrownBy(() -> new Pkcs12MasterKey(dir.resolve("none.p12"), "pw", "caas-master"))
                .isInstanceOf(IllegalStateException.class).hasMessageContaining("none.p12");
    }

    @Test
    void aWrongPasswordFailsNamingTheFile() {
        Path file = dir.resolve("master.p12");
        keystoreAsTheServerWroteIt(file, "pw");
        assertThatThrownBy(() -> new Pkcs12MasterKey(file, "wrong", "caas-master")).hasMessageContaining("master.p12");
    }
}
