package com.org.learning.crypto.symmetric;

import com.org.learning.crypto.common.Bytes;
import com.org.learning.crypto.common.CryptoException;
import com.org.learning.crypto.symmetric.aes.AesKeys;
import com.org.learning.crypto.symmetric.aes.gcm.AesGcm;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import javax.crypto.SecretKey;
import javax.crypto.spec.SecretKeySpec;
import java.nio.file.Path;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class SecretKeyStoreTest {

    private static final char[] PASSWORD = "changeit".toCharArray();

    @TempDir
    Path directory;

    @Test
    void savedKeysLoadBackUnchangedAndStillWork() {
        // given
        Path file = directory.resolve("keys.p12");
        SecretKey aesKey = AesKeys.generate(256);
        SecretKey hmacKey = new SecretKeySpec(Bytes.random(32), "HmacSHA256");

        // when: the second save reopens the file and adds an entry
        SecretKeyStore.save(file, PASSWORD, "orders-aes", aesKey);
        SecretKeyStore.save(file, PASSWORD, "webhook-hmac", hmacKey);
        SecretKey loadedAes = SecretKeyStore.load(file, PASSWORD, "orders-aes");

        // then
        assertThat(loadedAes.getEncoded()).isEqualTo(aesKey.getEncoded());
        assertThat(SecretKeyStore.load(file, PASSWORD, "webhook-hmac").getEncoded()).isEqualTo(hmacKey.getEncoded());
        byte[] message = new AesGcm(aesKey).encrypt(Bytes.utf8("encrypted before the restart"));
        assertThat(new AesGcm(loadedAes).decrypt(message)).asString().isEqualTo("encrypted before the restart");
    }

    @Test
    void theWrongPasswordIsRejected() {
        Path file = directory.resolve("keys.p12");
        SecretKeyStore.save(file, PASSWORD, "orders-aes", AesKeys.generate(128));

        assertThatThrownBy(() -> SecretKeyStore.load(file, "guess".toCharArray(), "orders-aes"))
                .isInstanceOf(CryptoException.class);
    }

    @Test
    void anUnknownAliasIsRejected() {
        Path file = directory.resolve("keys.p12");
        SecretKeyStore.save(file, PASSWORD, "orders-aes", AesKeys.generate(128));

        assertThatThrownBy(() -> SecretKeyStore.load(file, PASSWORD, "payments-aes"))
                .isInstanceOf(CryptoException.class)
                .hasMessageContaining("payments-aes");
    }
}
