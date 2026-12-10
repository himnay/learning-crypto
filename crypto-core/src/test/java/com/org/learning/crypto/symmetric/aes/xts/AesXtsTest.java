package com.org.learning.crypto.symmetric.aes.xts;

import com.org.learning.crypto.common.Bytes;
import com.org.learning.crypto.hash.nonkeyed.sha2.Sha2;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

import java.util.Arrays;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * IEEE 1619 vectors, plus values computed with Python's cryptography 46 (OpenSSL 3.5). IEEE vector 1 uses two
 * all-zero key halves, which OpenSSL and this class refuse, so the tests start at vector 2.
 */
class AesXtsTest {

    private static final byte[] COUNTING_KEY = range(32);

    @Test
    @DisplayName("IEEE 1619 vector 2: one 32-byte data unit")
    void ieee1619Vector2() {
        byte[] key = Bytes.concat(filled(16, 0x11), filled(16, 0x22));

        byte[] ciphertext = new AesXts(key).encryptSector(0x3333333333L, filled(32, 0x44));

        assertThat(Bytes.hex(ciphertext)).isEqualTo("c454185e6a16936e39334038acef838bfb186fff7480adc4289382ecd6d394f0");
    }

    @ParameterizedTest(name = "vector {0}: {1} bytes")
    @CsvSource({
            "15, 17, 6c1625db4671522d3d7599601de7ca09ed",
            "16, 18, d069444b7a7e0cab09e24447d24deb1fedbf",
            "17, 19, e5df1351c0544ba1350b3363cd8ef4beedbf9d",
            "18, 20, 9d84c813f719aa2c7be3f66171c7c5c2edbf9dac"
    })
    @DisplayName("IEEE 1619 ciphertext-stealing vectors: output exactly as long as input")
    void ieee1619CiphertextStealing(int vector, int length, String expected) {
        AesXts xts = new AesXts(Bytes.fromHex(
                "fffefdfcfbfaf9f8f7f6f5f4f3f2f1f0bfbebdbcbbbab9b8b7b6b5b4b3b2b1b0"));
        byte[] plaintext = range(length);

        byte[] ciphertext = xts.encryptSector(0x123456789aL, plaintext);

        assertThat(Bytes.hex(ciphertext)).isEqualTo(expected);
        assertThat(xts.decryptSector(0x123456789aL, ciphertext)).isEqualTo(plaintext);
    }

    @Test
    @DisplayName("a 512-byte sector, as a disk would see it")
    void aWholeSector() {
        byte[] ciphertext = new AesXts(COUNTING_KEY).encryptSector(7, pattern(512));

        assertThat(Sha2.SHA_256.hex(ciphertext))
                .isEqualTo("dfc4d045cc0d05ad31c9af7f0d38d6e2a412affab7afdf2df1b7c58256b5e2da");
    }

    @Test
    @DisplayName("ciphertext stealing: the short last block is the head of the stolen block's ciphertext")
    void ciphertextStealingIsVisible() {
        AesXts xts = new AesXts(COUNTING_KEY);

        byte[] full = xts.encryptSector(7, pattern(32));
        byte[] stolen = xts.encryptSector(7, pattern(47));

        assertThat(Bytes.hex(full)).isEqualTo("57ebf2de103bf719e092f7449bbfab70440d100cf6dc2fc5cb0e90f430e0068b");
        assertThat(Bytes.hex(stolen)).isEqualTo("57ebf2de103bf719e092f7449bbfab70e56969a7f0efa2b96651dd4a95a61f02"
                + "440d100cf6dc2fc5cb0e90f430e006");
        assertThat(Arrays.copyOfRange(stolen, 32, 47)).isEqualTo(Arrays.copyOfRange(full, 16, 31));
    }

    @Test
    void decryptReversesEncryptForEveryLength() {
        AesXts xts = new AesXts(Bytes.random(64));
        for (int length = 16; length <= 100; length++) {
            byte[] plaintext = Bytes.random(length);
            assertThat(xts.decryptSector(42, xts.encryptSector(42, plaintext))).as("length %d", length)
                    .isEqualTo(plaintext);
        }
    }

    @Test
    @DisplayName("the tweak hides patterns: same data, different sector or block position, different ciphertext")
    void tweakHidesRepeats() {
        AesXts xts = new AesXts(Bytes.random(32));
        byte[] twoEqualBlocks = new byte[32];

        byte[] sector1 = xts.encryptSector(1, twoEqualBlocks);
        byte[] sector2 = xts.encryptSector(2, twoEqualBlocks);

        assertThat(Arrays.copyOf(sector1, 16)).isNotEqualTo(Arrays.copyOfRange(sector1, 16, 32));
        assertThat(sector1).isNotEqualTo(sector2);
        assertThat(xts.encryptSector(1, twoEqualBlocks)).as("deterministic per sector").isEqualTo(sector1);
    }

    @Test
    @DisplayName("no authentication: a flipped bit garbles one block silently and leaves the others intact")
    void noAuthentication() {
        AesXts xts = new AesXts(Bytes.random(32));
        byte[] plaintext = Bytes.utf8("block one 16 by.block two 16 by.block three 16 b");
        byte[] ciphertext = xts.encryptSector(9, plaintext);

        byte[] decrypted = xts.decryptSector(9, Bytes.withBitFlipped(ciphertext, 8 * 20));

        assertThat(Arrays.copyOfRange(decrypted, 0, 16)).isEqualTo(Arrays.copyOfRange(plaintext, 0, 16));
        assertThat(Arrays.copyOfRange(decrypted, 16, 32)).isNotEqualTo(Arrays.copyOfRange(plaintext, 16, 32));
        assertThat(Arrays.copyOfRange(decrypted, 32, 48)).isEqualTo(Arrays.copyOfRange(plaintext, 32, 48));
    }

    @Test
    void rejectsShortInputAndEqualKeyHalves() {
        AesXts xts = new AesXts(Bytes.random(32));
        assertThatThrownBy(() -> xts.encryptSector(0, new byte[15])).isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> new AesXts(new byte[32])).isInstanceOf(IllegalArgumentException.class);
    }

    private static byte[] range(int length) {
        byte[] bytes = new byte[length];
        for (int i = 0; i < length; i++) {
            bytes[i] = (byte) i;
        }
        return bytes;
    }

    private static byte[] pattern(int length) {
        byte[] bytes = new byte[length];
        for (int i = 0; i < length; i++) {
            bytes[i] = (byte) (i * 7);
        }
        return bytes;
    }

    private static byte[] filled(int length, int value) {
        byte[] bytes = new byte[length];
        Arrays.fill(bytes, (byte) value);
        return bytes;
    }
}
