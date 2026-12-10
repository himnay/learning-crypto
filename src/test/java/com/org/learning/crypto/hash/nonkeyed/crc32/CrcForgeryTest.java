package com.org.learning.crypto.hash.nonkeyed.crc32;

import com.org.learning.crypto.common.Bytes;
import com.org.learning.crypto.hash.keyed.hmac.Hmac;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.Arrays;
import java.util.Random;
import java.util.zip.CRC32;

import static org.assertj.core.api.Assertions.assertThat;

class CrcForgeryTest {

    @Test
    @DisplayName("CRC-32 and CRC-32C of \"123456789\" are the catalogue check values")
    void checkValues() {
        byte[] check = Bytes.utf8("123456789");

        assertThat(Crc32.crc32(check)).isEqualTo(0xcbf43926);
        assertThat(Crc32.crc32c(check)).isEqualTo(0xe3069283);
    }

    @Test
    void fromScratchMatchesTheJdk() {
        Random random = new Random(32);
        for (int length = 0; length < 200; length++) {
            byte[] data = new byte[length];
            random.nextBytes(data);
            CRC32 jdk = new CRC32();
            jdk.update(data);
            assertThat(Crc32.crc32(data)).isEqualTo((int) jdk.getValue());
        }
    }

    @Test
    @DisplayName("CRC is linear: crc(a ⊕ b) = crc(a) ⊕ crc(b) ⊕ crc(zeros)")
    void crcIsLinear() {
        byte[] a = Bytes.random(64);
        byte[] b = Bytes.random(64);

        assertThat(Crc32.crc32(Bytes.xor(a, b)))
                .isEqualTo(Crc32.crc32(a) ^ Crc32.crc32(b) ^ Crc32.crc32(new byte[64]));
    }

    @Test
    void fourAppendedBytesReachAnyTargetCrc() {
        Random random = new Random(2026);
        for (int trial = 0; trial < 500; trial++) {
            byte[] message = new byte[random.nextInt(100)];
            random.nextBytes(message);
            int target = random.nextInt();

            assertThat(Crc32.crc32(CrcForgery.forge(message, target))).isEqualTo(target);
        }
    }

    @Test
    @DisplayName("an attacker edits a payment and fixes the CRC; an HMAC still catches it")
    void editedMessageKeepsItsCrcButNotItsMac() {
        // given: the original message and its checksum and MAC
        byte[] original = Bytes.utf8("pay alice 100 EUR");
        byte[] key = Hmac.newKey(Hmac.Algorithm.HMAC_SHA256);
        Hmac hmac = new Hmac(Hmac.Algorithm.HMAC_SHA256, key);
        byte[] tag = hmac.tag(original);

        // when: the attacker changes the amount and appends four bytes
        byte[] forged = CrcForgery.forge(Bytes.utf8("pay alice 900 EUR"), Crc32.crc32(original));

        // then
        assertThat(Crc32.crc32(forged)).isEqualTo(Crc32.crc32(original));
        assertThat(Arrays.copyOf(forged, 17)).isEqualTo(Bytes.utf8("pay alice 900 EUR"));
        assertThat(hmac.verify(forged, tag)).isFalse();
    }
}
