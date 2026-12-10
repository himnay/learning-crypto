package com.org.learning.crypto.symmetric.sm4;

import com.org.learning.crypto.common.Bytes;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;

/** Both examples are from the SM4 standard (GB/T 32907-2016, Appendix A). */
class Sm4Test {

    private static final byte[] KEY = Bytes.fromHex("0123456789abcdeffedcba9876543210");

    @Test
    @DisplayName("example 1: one block, key = plaintext")
    void example1() {
        assertThat(Bytes.hex(Sm4.encryptBlock(KEY, KEY))).isEqualTo("681edf34d206965e86b3e94f536e4246");
    }

    @Test
    @DisplayName("example 2: the same block encrypted 1,000,000 times in a row")
    void example2() {
        byte[] block = KEY;
        for (int i = 0; i < 1_000_000; i++) {
            block = Sm4.encryptBlock(KEY, block);
        }

        assertThat(Bytes.hex(block)).isEqualTo("595298c7c6fd271f0402f804c33d3f66");
    }
}
