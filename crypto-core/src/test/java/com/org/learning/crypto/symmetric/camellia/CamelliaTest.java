package com.org.learning.crypto.symmetric.camellia;

import com.org.learning.crypto.common.Bytes;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

import static org.assertj.core.api.Assertions.assertThat;

class CamelliaTest {

    @ParameterizedTest(name = "{0}-bit key")
    @CsvSource({
            "128, 0123456789abcdeffedcba9876543210, 67673138549669730857065648eabe43",
            "192, 0123456789abcdeffedcba98765432100011223344556677, b4993401b3e996f84ee5cee7d79b09b9",
            "256, 0123456789abcdeffedcba987654321000112233445566778899aabbccddeeff, 9acc237dff16d76c20ef7c919e3a7509"
    })
    @DisplayName("matches the RFC 3713 test data")
    void matchesRfc3713(int bits, String key, String expected) {
        byte[] block = Camellia.encryptBlock(Bytes.fromHex(key), Bytes.fromHex("0123456789abcdeffedcba9876543210"));

        assertThat(Bytes.hex(block)).isEqualTo(expected);
    }
}
