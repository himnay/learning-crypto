package com.org.learning.crypto.symmetric.aes.ofb;

import com.org.learning.crypto.common.Bytes;
import com.org.learning.crypto.symmetric.aes.AesKeys;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import javax.crypto.Cipher;

import static com.org.learning.crypto.common.Bytes.utf8;
import static com.org.learning.crypto.symmetric.aes.Sp80038a.IV;
import static com.org.learning.crypto.symmetric.aes.Sp80038a.KEY;
import static com.org.learning.crypto.symmetric.aes.Sp80038a.OFB;
import static com.org.learning.crypto.symmetric.aes.Sp80038a.PLAINTEXT;
import static org.assertj.core.api.Assertions.assertThat;

class AesOfbTest {

    @Test
    @DisplayName("NIST SP 800-38A F.4.1")
    void matchesSp80038a() {
        AesOfb ofb = new AesOfb(AesKeys.of(KEY));

        assertThat(ofb.run(Cipher.ENCRYPT_MODE, IV, PLAINTEXT)).isEqualTo(OFB);
        assertThat(ofb.run(Cipher.DECRYPT_MODE, IV, OFB)).isEqualTo(PLAINTEXT);
    }

    @Test
    @DisplayName("a reused IV reuses the keystream: C1 ⊕ C2 = P1 ⊕ P2")
    void reusedIvLeaksTheXorOfThePlaintexts() {
        // given
        AesOfb ofb = new AesOfb(AesKeys.generate(128));
        byte[] iv = Bytes.random(16);
        byte[] first = utf8("meet at the pier");
        byte[] second = utf8("bring the papers");

        // when
        byte[] c1 = ofb.run(Cipher.ENCRYPT_MODE, iv, first);
        byte[] c2 = ofb.run(Cipher.ENCRYPT_MODE, iv, second);

        // then: knowing one plaintext reveals the other, without the key
        assertThat(Bytes.xor(c1, c2)).isEqualTo(Bytes.xor(first, second));
        assertThat(Bytes.xor(Bytes.xor(c1, c2), first)).isEqualTo(second);
    }
}
