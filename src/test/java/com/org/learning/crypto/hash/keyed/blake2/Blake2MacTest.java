package com.org.learning.crypto.hash.keyed.blake2;

import com.org.learning.crypto.common.Bytes;
import com.org.learning.crypto.hash.keyed.MacFunction;
import com.org.learning.crypto.hash.nonkeyed.blake2.Blake2b;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.stream.IntStream;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class Blake2MacTest {

    @Test
    @DisplayName("keyed BLAKE2b matches the reference implementation's first keyed test vector")
    void keyedBlake2bMatchesReferenceKat() {
        // given: key = 00 01 02 ... 3f, empty message (blake2b-kat.txt)
        byte[] key = new byte[64];
        IntStream.range(0, 64).forEach(i -> key[i] = (byte) i);

        // when
        MacFunction mac = new Blake2bMac(key);

        // then
        assertThat(Bytes.hex(mac.tag(new byte[0]))).isEqualTo(
                "10ebb67700b1868efb4417987acf4690ae9d972fb7a590c2f02871799aaa4786"
                        + "b5e996e8f0f4eb981fc214b005f42d2ff4233499391653df7aefcbc13fc51568");
    }

    @Test
    @DisplayName("the key changes the output: keyed BLAKE2b is not the plain hash")
    void keyedOutputDiffersFromThePlainHash() {
        byte[] message = Bytes.utf8("abc");

        assertThat(new Blake2bMac(Bytes.random(32)).tag(message)).isNotEqualTo(new Blake2b().hash(message));
    }

    @Test
    void keyedModeIsAMac() {
        // given
        byte[] message = Bytes.utf8("deploy build 1234");
        MacFunction mac = new Blake2sMac(Bytes.random(32));

        // when / then
        assertThat(mac.verify(message, mac.tag(message))).isTrue();
        assertThat(mac.verify(Bytes.utf8("deploy build 1235"), mac.tag(message))).isFalse();
        assertThat(new Blake2sMac(Bytes.random(32)).verify(message, mac.tag(message))).isFalse();
    }

    @Test
    void rejectsIllegalSizes() {
        assertThatThrownBy(() -> new Blake2sMac(new byte[33])).isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> new Blake2bMac(new byte[0])).isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> new Blake2bMac(new byte[32], 65)).isInstanceOf(IllegalArgumentException.class);
    }
}
