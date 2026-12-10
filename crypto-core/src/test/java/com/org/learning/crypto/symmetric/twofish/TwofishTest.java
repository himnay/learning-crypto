package com.org.learning.crypto.symmetric.twofish;

import com.org.learning.crypto.common.Bytes;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;

/** From the Twofish paper's ecb_tbl.txt and ecb_ival.txt (cross-checked with libgcrypt 1.12). */
class TwofishTest {

    @Test
    @DisplayName("the chained 128-bit table: each output becomes the next plaintext, the previous one the key")
    void chained128BitTable() {
        byte[] zero = new byte[16];

        byte[] c1 = Twofish.encryptBlock(zero, zero);
        byte[] c2 = Twofish.encryptBlock(zero, c1);
        byte[] c3 = Twofish.encryptBlock(c1, c2);

        assertThat(Bytes.hex(c1)).isEqualTo("9f589f5cf6122c32b6bfec2f2ae8c35a");
        assertThat(Bytes.hex(c2)).isEqualTo("d491db16e7b1c39e86cb086b789f5419");
        assertThat(Bytes.hex(c3)).isEqualTo("019f9809de1711858faac3a3ba20fbc3");
    }

    @Test
    void the256BitKeyExample() {
        byte[] key = Bytes.fromHex("0123456789abcdeffedcba987654321000112233445566778899aabbccddeeff");

        assertThat(Bytes.hex(Twofish.encryptBlock(key, new byte[16]))).isEqualTo("37527be0052334b89f0cfccae87cfa20");
    }
}
