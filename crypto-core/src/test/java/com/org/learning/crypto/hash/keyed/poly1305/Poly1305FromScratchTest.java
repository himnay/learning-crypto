package com.org.learning.crypto.hash.keyed.poly1305;

import com.org.learning.crypto.common.Bytes;
import org.bouncycastle.crypto.macs.Poly1305;
import org.bouncycastle.crypto.params.KeyParameter;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class Poly1305FromScratchTest {

    @Test
    @DisplayName("RFC 8439 §2.5.2 test vector")
    void matchesRfc8439() {
        // given
        byte[] key = Bytes.fromHex("85d6be7857556d337f4452fe42d506a80103808afb0db2fd4abff6af4149f51b");

        // when
        byte[] tag = new Poly1305FromScratch(key).tag(Bytes.utf8("Cryptographic Forum Research Group"));

        // then
        assertThat(Bytes.hex(tag)).isEqualTo("a8061dc1305136c6c22b8baf0c0127a9");
    }

    @Test
    void matchesBouncyCastleForRandomKeysAndLengths() {
        for (int length = 0; length <= 100; length += 3) {
            byte[] key = Bytes.random(32);
            byte[] message = Bytes.random(length);
            assertThat(new Poly1305FromScratch(key).tag(message)).as("length %d", length).isEqualTo(reference(key, message));
        }
    }

    @Test
    void clampingClearsTheDocumentedBits() {
        byte[] r = Poly1305FromScratch.clamp(Bytes.fromHex("ffffffffffffffffffffffffffffffff"));

        assertThat(Bytes.hex(r)).isEqualTo("ffffff0ffcffff0ffcffff0ffcffff0f");
    }

    @Test
    void keysAreExactly32Bytes() {
        assertThatThrownBy(() -> new Poly1305FromScratch(new byte[16])).isInstanceOf(IllegalArgumentException.class);
    }

    private static byte[] reference(byte[] key, byte[] message) {
        Poly1305 poly1305 = new Poly1305(); // no cipher: the 32-byte key is used directly, as in RFC 8439
        poly1305.init(new KeyParameter(key));
        poly1305.update(message, 0, message.length);
        byte[] tag = new byte[16];
        poly1305.doFinal(tag, 0);
        return tag;
    }
}
