package com.org.learning.crypto.hash.nonkeyed.murmur3;

import com.org.learning.crypto.common.Bytes;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

import java.util.HexFormat;

import static org.assertj.core.api.Assertions.assertThat;

class MurmurHash3Test {

    /** Expected values cross-checked with Guava 33.7.2's {@code Hashing.murmur3_32_fixed(seed)}. */
    @ParameterizedTest(name = "\"{0}\" seed {1}")
    @CsvSource({
            "'', 00000000, 00000000",
            "'', 00000001, 514e28b7",
            "'', ffffffff, 81f16f39",
            "aaaa, 9747b28c, 5a97808a",
            "abc, 00000000, b3dd93fa",
            "'Hello, world!', 9747b28c, 24884cba",
            "The quick brown fox jumps over the lazy dog, 9747b28c, 2fa826cd"
    })
    void matchesTheReferenceImplementation(String input, String seed, String expected) {
        int hash = MurmurHash3.hash32(Bytes.utf8(input), HexFormat.fromHexDigits(seed));

        assertThat(hash).isEqualTo(HexFormat.fromHexDigits(expected));
    }

    @Test
    void fourZeroBytesAreNotTheEmptyInput() {
        assertThat(MurmurHash3.hash32(new byte[4], 0)).isEqualTo(0x2362f9de);
    }

    @Test
    @DisplayName("spreads 100,000 keys evenly over 16 buckets")
    void spreadsKeysEvenly() {
        int[] counts = new int[16];
        for (int i = 0; i < 100_000; i++) {
            counts[MurmurHash3.bucket("user-" + i, 16)]++;
        }

        for (int count : counts) {
            assertThat(count).isBetween(6_250 - 300, 6_250 + 300);
        }
    }
}
