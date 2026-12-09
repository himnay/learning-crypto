package com.org.learning.crypto.symmetric.aes.gcmsiv;

import com.org.learning.crypto.common.Bytes;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.Arrays;

import static com.org.learning.crypto.common.Bytes.fromHex;
import static com.org.learning.crypto.common.Bytes.utf8;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class AesGcmSivTest {

    private static final byte[] RFC_KEY = fromHex("01000000000000000000000000000000");
    private static final byte[] RFC_NONCE = fromHex("030000000000000000000000");

    @Test
    @DisplayName("RFC 8452 Appendix C.1 (AEAD_AES_128_GCM_SIV), first two vectors")
    void matchesRfc8452() {
        AesGcmSiv siv = new AesGcmSiv(RFC_KEY);

        assertThat(Bytes.hex(siv.encrypt(new byte[0], new byte[0], RFC_NONCE)))
                .isEqualTo("dc20e2d83f25705bb49e439eca56de25");
        assertThat(Bytes.hex(siv.encrypt(fromHex("0100000000000000"), new byte[0], RFC_NONCE)))
                .isEqualTo("b5d839330ac7b786578782fff6013b815b287c22493a364c");
    }

    @Test
    @DisplayName("nonce reuse only reveals that two messages were equal")
    void reusedNonceRevealsOnlyEquality() {
        // given
        AesGcmSiv siv = new AesGcmSiv(Bytes.random(32));
        byte[] nonce = Bytes.random(12);
        byte[] first = utf8("salary: 85000 GBP");
        byte[] second = utf8("salary: 99000 GBP");

        // when
        byte[] c1 = siv.encrypt(first, new byte[0], nonce);
        byte[] c1Again = siv.encrypt(first, new byte[0], nonce);
        byte[] c2 = siv.encrypt(second, new byte[0], nonce);

        // then: equal messages are visible as equal, but unlike GCM there is no keystream reuse
        assertThat(c1Again).isEqualTo(c1);
        assertThat(Bytes.xor(Arrays.copyOf(c1, first.length), Arrays.copyOf(c2, second.length)))
                .isNotEqualTo(Bytes.xor(first, second));
    }

    @Test
    void keysAre16Or32Bytes() {
        assertThatThrownBy(() -> new AesGcmSiv(new byte[24])).isInstanceOf(IllegalArgumentException.class);
    }
}
