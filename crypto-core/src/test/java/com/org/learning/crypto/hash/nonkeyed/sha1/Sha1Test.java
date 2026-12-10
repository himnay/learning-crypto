package com.org.learning.crypto.hash.nonkeyed.sha1;

import com.org.learning.crypto.common.Bytes;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

import static org.assertj.core.api.Assertions.assertThat;

class Sha1Test {

    @ParameterizedTest(name = "SHA-1(\"{0}\")")
    @CsvSource({
            "'', da39a3ee5e6b4b0d3255bfef95601890afd80709",
            "abc, a9993e364706816aba3e25717850c26c9cd0d89d",
            "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq, 84983e441c3bd26ebaae4aa1f95129e5e54670f1"
    })
    @DisplayName("matches the FIPS 180 examples")
    void matchesFips180Examples(String input, String expected) {
        assertThat(new Sha1().hex(Bytes.utf8(input))).isEqualTo(expected);
    }
}
