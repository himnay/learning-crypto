package com.org.learning.crypto.symmetric.rc4;

import com.org.learning.crypto.common.Bytes;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

import java.util.Random;

import static com.org.learning.crypto.common.Bytes.utf8;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class Rc4Test {

    @ParameterizedTest(name = "key \"{0}\"")
    @CsvSource({
            "Key, Plaintext, bbf316e8d940af0ad3",
            "Wiki, pedia, 1021bf0420",
            "Secret, Attack at dawn, 45a01f645fc35b383552544b9bf5"
    })
    @DisplayName("the classic RC4 examples")
    void fromScratchMatchesTheClassicExamples(String key, String plaintext, String ciphertext) {
        assertThat(Bytes.hex(Rc4FromScratch.apply(utf8(key), utf8(plaintext)))).isEqualTo(ciphertext);
    }

    @Test
    @DisplayName("RFC 6229: the first 32 keystream bytes for the 40-bit key 0102030405")
    void keystreamMatchesRfc6229() {
        assertThat(Bytes.hex(Rc4FromScratch.keystream(Bytes.fromHex("0102030405"), 32)))
                .isEqualTo("b2396305f03dc027ccc3524a0a1118a86982944f18fc82d589c403a47a0d0919");
    }

    @Test
    void theJdksArcfourMatchesTheExampleItAccepts() {
        // the JDK refuses keys shorter than 5 bytes, so only "Secret" of the three examples fits
        assertThat(Bytes.hex(new Rc4(utf8("Secret")).encrypt(utf8("Attack at dawn"))))
                .isEqualTo("45a01f645fc35b383552544b9bf5");
    }

    @Test
    void fromScratchProducesExactlyWhatTheJdkProduces() {
        for (int keyLength = 5; keyLength <= 128; keyLength += 9) {
            byte[] key = Bytes.random(keyLength);
            byte[] plaintext = Bytes.random(keyLength * 2);
            assertThat(Rc4FromScratch.apply(key, plaintext)).isEqualTo(new Rc4(key).encrypt(plaintext));
        }
    }

    @Test
    @DisplayName("bias: the second keystream byte is zero twice as often as it should be (Mantin–Shamir, 2001)")
    void secondKeystreamByteIsBiasedTowardsZero() {
        // given
        Random random = new Random(2001); // seeded: a reproducible statistic, not real keys
        int keys = 65_536;
        int zeros = 0;

        // when
        for (int i = 0; i < keys; i++) {
            byte[] key = new byte[16];
            random.nextBytes(key);
            if (Rc4FromScratch.keystream(key, 2)[1] == 0) {
                zeros++;
            }
        }

        // then: a fair byte is zero 256 times in 65,536; RC4's second byte about 512 times
        assertThat(zeros).isGreaterThan(400);
    }

    @Test
    @DisplayName("no IV: one key used twice is a two-time pad")
    void reusingAKeyLeaksTheXorOfThePlaintexts() {
        Rc4 rc4 = new Rc4(Bytes.random(16));
        byte[] first = utf8("wifi frame one..");
        byte[] second = utf8("wifi frame two..");

        assertThat(Bytes.xor(rc4.encrypt(first), rc4.encrypt(second))).isEqualTo(Bytes.xor(first, second));
    }

    @Test
    void rejectsKeySizesOutsideEachImplementationsRange() {
        assertThatThrownBy(() -> new Rc4(new byte[4])).isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> Rc4FromScratch.keystream(new byte[0], 1)).isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> Rc4FromScratch.keystream(new byte[257], 1))
                .isInstanceOf(IllegalArgumentException.class);
    }
}
