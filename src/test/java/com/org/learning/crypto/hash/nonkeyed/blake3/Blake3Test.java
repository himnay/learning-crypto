package com.org.learning.crypto.hash.nonkeyed.blake3;

import com.org.learning.crypto.common.Bytes;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.Arrays;

import static org.assertj.core.api.Assertions.assertThat;

/** Expected values for empty input come from the official BLAKE3 test_vectors.json. */
class Blake3Test {

    private static final String TEST_VECTOR_CONTEXT = "BLAKE3 2019-12-27 16:29:52 test vectors context";

    private final Blake3 blake3 = new Blake3();

    @Test
    void hashModeMatchesTheOfficialVector() {
        assertThat(blake3.hex(new byte[0]))
                .isEqualTo("af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262");
    }

    @Test
    void hashOfAbc() {
        assertThat(blake3.hex(Bytes.utf8("abc")))
                .isEqualTo("6437b3ac38465133ffb63b75273a8db548c558465d79db03fd359c6cd5bd9d85");
    }

    @Test
    void deriveKeyModeMatchesTheOfficialVector() {
        byte[] key = blake3.deriveKey(TEST_VECTOR_CONTEXT, new byte[0]);

        assertThat(Bytes.hex(key)).isEqualTo("2cc39783c223154fea8dfb7c1b1660f2ac2dcbd1c1de8277b0b0dd39b7e50d7d");
    }

    @Test
    @DisplayName("different contexts derive independent keys from the same material")
    void contextSeparatesDerivedKeys() {
        byte[] material = Bytes.random(32);

        assertThat(blake3.deriveKey("app 2026 encryption key", material))
                .isNotEqualTo(blake3.deriveKey("app 2026 signing key", material));
    }

    @Test
    void outputCanBeAnyLengthAndShortOutputsArePrefixes() {
        byte[] message = Bytes.utf8("extendable output");

        byte[] long100 = new Blake3(100).hash(message);

        assertThat(long100).hasSize(100);
        assertThat(Arrays.copyOf(long100, 32)).isEqualTo(blake3.hash(message));
    }
}
