package com.org.learning.crypto.symmetric.aes.cfb;

import com.org.learning.crypto.symmetric.aes.AesKeys;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import javax.crypto.Cipher;

import static com.org.learning.crypto.symmetric.aes.Sp80038a.CFB128;
import static com.org.learning.crypto.symmetric.aes.Sp80038a.IV;
import static com.org.learning.crypto.symmetric.aes.Sp80038a.KEY;
import static com.org.learning.crypto.symmetric.aes.Sp80038a.PLAINTEXT;
import static org.assertj.core.api.Assertions.assertThat;

class AesCfbTest {

    @Test
    @DisplayName("NIST SP 800-38A F.3.13 (CFB128)")
    void matchesSp80038a() {
        AesCfb cfb = new AesCfb(AesKeys.of(KEY));

        assertThat(cfb.run(Cipher.ENCRYPT_MODE, IV, PLAINTEXT)).isEqualTo(CFB128);
        assertThat(cfb.run(Cipher.DECRYPT_MODE, IV, CFB128)).isEqualTo(PLAINTEXT);
    }

    @Test
    void needsNoPadding() {
        assertThat(new AesCfb(AesKeys.generate(128)).encrypt(new byte[21])).hasSize(16 + 21);
    }
}
