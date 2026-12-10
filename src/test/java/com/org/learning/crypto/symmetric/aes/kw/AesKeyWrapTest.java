package com.org.learning.crypto.symmetric.aes.kw;

import com.org.learning.crypto.common.Bytes;
import com.org.learning.crypto.common.CryptoException;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class AesKeyWrapTest {

    @ParameterizedTest(name = "RFC 3394 {0}")
    @CsvSource({
            "'4.1: 128-bit KEK, 128-bit key', 000102030405060708090a0b0c0d0e0f, 00112233445566778899aabbccddeeff, "
                    + "1fa68b0a8112b447aef34bd8fb5a7b829d3e862371d2cfe5",
            "'4.6: 256-bit KEK, 256-bit key', 000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f, "
                    + "00112233445566778899aabbccddeeff000102030405060708090a0b0c0d0e0f, "
                    + "28c9f404c4b810f4cbccb35cfb87f8263f5786e2d80ed326cbc7f0e71a99f43bfb988b9b7a02dd21"
    })
    @DisplayName("JDK and from-scratch key wrap both match RFC 3394, and unwrap back")
    void matchesRfc3394(String name, String kek, String key, String expected) {
        byte[] kekBytes = Bytes.fromHex(kek);

        assertThat(Bytes.hex(AesKeyWrap.wrap(kekBytes, Bytes.fromHex(key)))).isEqualTo(expected);
        assertThat(Bytes.hex(AesKeyWrapFromScratch.wrap(kekBytes, Bytes.fromHex(key)))).isEqualTo(expected);
        assertThat(Bytes.hex(AesKeyWrap.unwrap(kekBytes, Bytes.fromHex(expected)))).isEqualTo(key);
        assertThat(Bytes.hex(AesKeyWrapFromScratch.unwrap(kekBytes, Bytes.fromHex(expected)))).isEqualTo(key);
    }

    @ParameterizedTest(name = "RFC 5649: {0}-byte key")
    @CsvSource({
            "20, c37b7e6492584340bed12207808941155068f738, 138bdeaa9b8fa7fc61f97742e72248ee5ae6ae5360d1ae6a5f54f373fa543b6a",
            "7, 466f7250617369, afbeb0f07dfbf5419200f2ccb50bb24f"
    })
    @DisplayName("key wrap with padding takes keys of any length")
    void matchesRfc5649(int length, String key, String expected) {
        byte[] kek = Bytes.fromHex("5840df6e29b02af1ab493b705bf16ea1ae8338f4dcc176a8");

        assertThat(Bytes.hex(AesKeyWrap.wrapWithPadding(kek, Bytes.fromHex(key)))).isEqualTo(expected);
        assertThat(Bytes.hex(AesKeyWrap.unwrapWithPadding(kek, Bytes.fromHex(expected)))).isEqualTo(key);
    }

    @Test
    void fromScratchMatchesTheJdkForRandomKeys() {
        for (int length = 16; length <= 64; length += 8) {
            byte[] kek = Bytes.random(32);
            byte[] key = Bytes.random(length);

            assertThat(AesKeyWrapFromScratch.wrap(kek, key)).isEqualTo(AesKeyWrap.wrap(kek, key));
        }
    }

    @Test
    @DisplayName("a changed wrapped key or the wrong KEK fails the A6A6… integrity check")
    void detectsTamperingAndTheWrongKek() {
        byte[] kek = Bytes.random(32);
        byte[] wrapped = AesKeyWrap.wrap(kek, Bytes.random(32));
        byte[] tampered = Bytes.withBitFlipped(wrapped, 100);

        assertThatThrownBy(() -> AesKeyWrap.unwrap(kek, tampered)).isInstanceOf(CryptoException.class);
        assertThatThrownBy(() -> AesKeyWrapFromScratch.unwrap(kek, tampered)).isInstanceOf(CryptoException.class);
        assertThatThrownBy(() -> AesKeyWrapFromScratch.unwrap(Bytes.random(32), wrapped))
                .isInstanceOf(CryptoException.class);
    }
}
