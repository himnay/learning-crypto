package com.org.learning.crypto.hash.nonkeyed.sm3;

import com.org.learning.crypto.common.Bytes;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;

/** Both examples are the ones printed in the SM3 standard (GB/T 32905-2016, Appendix A). */
class Sm3Test {

    @Test
    @DisplayName("SM3(\"abc\") from the standard's example 1")
    void abc() {
        assertThat(new Sm3().hex(Bytes.utf8("abc")))
                .isEqualTo("66c7f0f462eeedd9d1f2d46bdc10e4e24167c4875cf2f7a2297da02b8f4ba8e0");
    }

    @Test
    @DisplayName("SM3(\"abcd\" × 16) from the standard's example 2: exactly one 512-bit block before padding")
    void oneFullBlock() {
        assertThat(new Sm3().hex(Bytes.utf8("abcd".repeat(16))))
                .isEqualTo("debe9ff92275b8a138604889c18e5a4d6fdb70e5387e5765293dcba39c0c5732");
    }
}
