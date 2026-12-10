package com.org.learning.crypto.symmetric.aes.cbc;

import com.org.learning.crypto.common.Bytes;
import com.org.learning.crypto.symmetric.aes.AesKeys;
import org.junit.jupiter.api.Test;

import static com.org.learning.crypto.symmetric.aes.Sp80038a.CBC;
import static com.org.learning.crypto.symmetric.aes.Sp80038a.IV;
import static com.org.learning.crypto.symmetric.aes.Sp80038a.KEY;
import static com.org.learning.crypto.symmetric.aes.Sp80038a.PLAINTEXT;
import static org.assertj.core.api.Assertions.assertThat;

class CbcFromScratchTest {

    @Test
    void matchesSp80038a() {
        assertThat(CbcFromScratch.encryptBlocks(KEY, IV, PLAINTEXT)).isEqualTo(CBC);
        assertThat(CbcFromScratch.decryptBlocks(KEY, IV, CBC)).isEqualTo(PLAINTEXT);
    }

    @Test
    void producesExactlyWhatTheJdkProduces() {
        for (int length = 0; length <= 100; length += 3) {
            byte[] key = Bytes.random(16 + 8 * (length % 3));
            byte[] iv = Bytes.random(16);
            byte[] plaintext = Bytes.random(length);

            byte[] ours = CbcFromScratch.encrypt(key, iv, plaintext);

            assertThat(ours).isEqualTo(new AesCbc(AesKeys.of(key)).encrypt(plaintext, iv));
            assertThat(CbcFromScratch.decrypt(key, iv, ours)).isEqualTo(plaintext);
        }
    }
}
