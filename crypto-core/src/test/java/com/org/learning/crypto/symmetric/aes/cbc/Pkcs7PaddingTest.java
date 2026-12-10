package com.org.learning.crypto.symmetric.aes.cbc;

import com.org.learning.crypto.common.Bytes;
import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class Pkcs7PaddingTest {

    @Test
    void padsWithNBytesOfValueN() {
        assertThat(Bytes.hex(Pkcs7Padding.pad(Bytes.utf8("abc"), 16)))
                .isEqualTo("6162630d0d0d0d0d0d0d0d0d0d0d0d0d"); // 13 bytes of 0x0d
    }

    @Test
    void alignedDataGetsAWholeBlockOfPadding() {
        byte[] padded = Pkcs7Padding.pad(new byte[16], 16);

        assertThat(padded).hasSize(32);
        assertThat(padded[31]).isEqualTo((byte) 16);
    }

    @Test
    void unpadReversesPadForEveryLength() {
        for (int length = 0; length <= 40; length++) {
            byte[] data = Bytes.random(length);
            assertThat(Pkcs7Padding.unpad(Pkcs7Padding.pad(data, 16), 16)).isEqualTo(data);
        }
    }

    @Test
    void rejectsMalformedPadding() {
        byte[] zeroLast = new byte[16];
        byte[] tooLong = Bytes.fromHex("000000000000000000000000000000" + "11");
        byte[] inconsistent = Bytes.fromHex("0000000000000000000000000000" + "0302");

        assertThatThrownBy(() -> Pkcs7Padding.unpad(zeroLast, 16)).isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> Pkcs7Padding.unpad(tooLong, 16)).isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> Pkcs7Padding.unpad(inconsistent, 16)).isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> Pkcs7Padding.unpad(new byte[15], 16)).isInstanceOf(IllegalArgumentException.class);
    }
}
