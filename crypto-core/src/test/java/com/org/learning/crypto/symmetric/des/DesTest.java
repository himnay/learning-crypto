package com.org.learning.crypto.symmetric.des;

import com.org.learning.crypto.common.Bytes;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import static com.org.learning.crypto.common.Bytes.fromHex;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class DesTest {

    private static final byte[] KEY = fromHex("133457799bbcdff1");
    private static final byte[] PLAINTEXT = fromHex("0123456789abcdef");

    @Test
    @DisplayName("the worked example from Grabbe's 'The DES Algorithm Illustrated'")
    void matchesTheWorkedExample() {
        assertThat(Bytes.hex(Des.encryptBlock(KEY, PLAINTEXT))).isEqualTo("85e813540f0ab405");
    }

    @Test
    @DisplayName("only 56 of the 64 key bits count: the low bit of each byte is parity")
    void parityBitsDoNotChangeTheCiphertext() {
        // given: the same key with every byte's lowest bit flipped
        byte[] otherParity = KEY.clone();
        for (int i = 0; i < otherParity.length; i++) {
            otherParity[i] ^= 1;
        }

        // when / then
        assertThat(Des.encryptBlock(otherParity, PLAINTEXT)).isEqualTo(Des.encryptBlock(KEY, PLAINTEXT));
    }

    @Test
    @DisplayName("weak key: encrypting twice under 0101010101010101 gives back the plaintext")
    void weakKeyIsItsOwnInverse() {
        byte[] weak = fromHex("0101010101010101");

        assertThat(Des.encryptBlock(weak, Des.encryptBlock(weak, PLAINTEXT))).isEqualTo(PLAINTEXT);
    }

    @Test
    void usesAnEightByteIvAndEightByteBlocks() {
        assertThat(new Des(Bytes.random(8)).encrypt(new byte[8])).hasSize(8 + 16);
    }

    @Test
    void keysAreExactly8Bytes() {
        assertThatThrownBy(() -> new Des(new byte[7])).isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> new Des(new byte[16])).isInstanceOf(IllegalArgumentException.class);
    }
}
