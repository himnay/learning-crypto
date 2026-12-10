package com.org.learning.crypto.symmetric.blowfish;

import com.org.learning.crypto.common.Bytes;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

import static com.org.learning.crypto.common.Bytes.fromHex;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class BlowfishTest {

    @ParameterizedTest(name = "key {0}")
    @CsvSource({
            "0000000000000000, 0000000000000000, 4ef997456198dd78",
            "ffffffffffffffff, ffffffffffffffff, 51866fd5b85ecb8a",
            "0123456789abcdef, 1111111111111111, 61f9c3802281b096"
    })
    @DisplayName("Eric Young's Blowfish test vectors")
    void matchesTheReferenceVectors(String key, String plaintext, String ciphertext) {
        assertThat(Bytes.hex(Blowfish.encryptBlock(fromHex(key), fromHex(plaintext)))).isEqualTo(ciphertext);
    }

    @Test
    @DisplayName("64-bit blocks: an 8-byte IV, and padding to a multiple of 8")
    void usesEightByteBlocks() {
        Blowfish blowfish = new Blowfish(Bytes.random(16));

        assertThat(blowfish.encrypt(new byte[7])).hasSize(8 + 8);
        assertThat(blowfish.encrypt(new byte[8])).hasSize(8 + 16);
    }

    @Test
    void acceptsKeysFrom32To448Bits() {
        byte[] plaintext = Bytes.utf8("variable key length");

        for (int length : new int[]{4, 16, 56}) {
            Blowfish blowfish = new Blowfish(Bytes.random(length));
            assertThat(blowfish.decrypt(blowfish.encrypt(plaintext))).isEqualTo(plaintext);
        }
        assertThatThrownBy(() -> new Blowfish(new byte[3])).isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> new Blowfish(new byte[57])).isInstanceOf(IllegalArgumentException.class);
    }
}
