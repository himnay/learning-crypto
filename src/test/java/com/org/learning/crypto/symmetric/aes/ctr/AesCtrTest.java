package com.org.learning.crypto.symmetric.aes.ctr;

import com.org.learning.crypto.common.Bytes;
import com.org.learning.crypto.symmetric.aes.AesKeys;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import javax.crypto.Cipher;
import java.util.Arrays;

import static com.org.learning.crypto.common.Bytes.utf8;
import static com.org.learning.crypto.symmetric.aes.Sp80038a.CTR;
import static com.org.learning.crypto.symmetric.aes.Sp80038a.CTR_INITIAL_COUNTER;
import static com.org.learning.crypto.symmetric.aes.Sp80038a.KEY;
import static com.org.learning.crypto.symmetric.aes.Sp80038a.PLAINTEXT;
import static org.assertj.core.api.Assertions.assertThat;

class AesCtrTest {

    @Test
    @DisplayName("NIST SP 800-38A F.5.1")
    void matchesSp80038a() {
        AesCtr ctr = new AesCtr(AesKeys.of(KEY));

        assertThat(ctr.run(Cipher.ENCRYPT_MODE, CTR_INITIAL_COUNTER, PLAINTEXT)).isEqualTo(CTR);
        assertThat(ctr.run(Cipher.DECRYPT_MODE, CTR_INITIAL_COUNTER, CTR)).isEqualTo(PLAINTEXT);
    }

    @Test
    void counterBlockIsARandomNonceThenAZeroBlockCounter() {
        byte[] message = new AesCtr(AesKeys.generate(128)).encrypt(utf8("hello"));

        assertThat(message).hasSize(16 + 5);
        assertThat(Arrays.copyOfRange(message, 12, 16)).containsOnly(0);
    }

    @Test
    @DisplayName("a reused nonce reuses the keystream: C1 ⊕ C2 = P1 ⊕ P2")
    void reusedNonceLeaksTheXorOfThePlaintexts() {
        // given
        AesCtr ctr = new AesCtr(AesKeys.generate(128));
        byte[] counterBlock = Arrays.copyOf(Bytes.random(12), 16);
        byte[] first = utf8("salary: 85000 GBP");
        byte[] second = utf8("salary: 99000 GBP");

        // when
        byte[] c1 = ctr.run(Cipher.ENCRYPT_MODE, counterBlock, first);
        byte[] c2 = ctr.run(Cipher.ENCRYPT_MODE, counterBlock, second);

        // then
        assertThat(Bytes.xor(c1, c2)).isEqualTo(Bytes.xor(first, second));
    }
}
