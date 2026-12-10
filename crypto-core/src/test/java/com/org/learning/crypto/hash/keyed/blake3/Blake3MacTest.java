package com.org.learning.crypto.hash.keyed.blake3;

import com.org.learning.crypto.common.Bytes;
import com.org.learning.crypto.hash.keyed.MacFunction;
import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/** Expected value for empty input comes from the official BLAKE3 test_vectors.json. */
class Blake3MacTest {

    private static final String TEST_VECTOR_KEY = "whats the Elvish word for friend";

    @Test
    void keyedModeMatchesTheOfficialVector() {
        byte[] tag = new Blake3Mac(Bytes.utf8(TEST_VECTOR_KEY)).tag(new byte[0]);

        assertThat(Bytes.hex(tag)).isEqualTo("92b2b75604ed3c761f9d6f62392c8a9227ad0ea3f09573e783f1498a4ed60d26");
    }

    @Test
    void verifiesItsOwnTagAndRejectsATamperedMessage() {
        MacFunction mac = new Blake3Mac(Bytes.random(32));
        byte[] tag = mac.tag(Bytes.utf8("cache entry v1"));

        assertThat(mac.verify(Bytes.utf8("cache entry v1"), tag)).isTrue();
        assertThat(mac.verify(Bytes.utf8("cache entry v2"), tag)).isFalse();
    }

    @Test
    void keyedModeNeedsExactly32Bytes() {
        assertThatThrownBy(() -> new Blake3Mac(new byte[16])).isInstanceOf(IllegalArgumentException.class);
    }
}
