package com.org.learning.crypto.hash.nonkeyed.sha3;

import com.org.learning.crypto.common.Bytes;
import org.junit.jupiter.api.Test;

import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Arrays;

import static org.assertj.core.api.Assertions.assertThat;

class ShakeTest {

    @Test
    void matchesFips202ExamplesForEmptyInput() {
        assertThat(Bytes.hex(Shake.SHAKE128.hash(new byte[0], 32)))
                .isEqualTo("7f9c2ba4e88f827d616045507605853ed73b8093f6efbc88eb1a6eacfa66ef26");
        assertThat(Bytes.hex(Shake.SHAKE256.hash(new byte[0], 64))).isEqualTo(
                "46b9dd2b0ba88d13233b3feb743eeb243fcd52ea62b81b82b50c27646ed5762f"
                        + "d75dc4ddd8c0f200cb05019d67b592f6fc821c49479ab48640292eacb3b7c4be");
    }

    @Test
    void aShorterOutputIsAPrefixOfALongerOne() {
        // given
        byte[] message = Bytes.utf8("extendable output");

        // when
        byte[] short16 = Shake.SHAKE256.hash(message, 16);
        byte[] long200 = Shake.SHAKE256.hash(message, 200);

        // then
        assertThat(Arrays.copyOf(long200, 16)).isEqualTo(short16);
    }

    @Test
    void agreesWithTheJdksFixedLengthShake() throws NoSuchAlgorithmException {
        // given
        byte[] message = Bytes.random(100);

        // when / then: the JDK only offers SHAKE128 with 256 bits of output and SHAKE256 with 512
        assertThat(Shake.SHAKE128.hash(message, 32)).isEqualTo(MessageDigest.getInstance("SHAKE128-256").digest(message));
        assertThat(Shake.SHAKE256.hash(message, 64)).isEqualTo(MessageDigest.getInstance("SHAKE256-512").digest(message));
    }
}
