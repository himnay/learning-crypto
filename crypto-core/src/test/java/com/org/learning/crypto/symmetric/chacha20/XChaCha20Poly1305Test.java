package com.org.learning.crypto.symmetric.chacha20;

import com.org.learning.crypto.common.Bytes;
import com.org.learning.crypto.common.CryptoException;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.Arrays;

import static com.org.learning.crypto.common.Bytes.fromHex;
import static com.org.learning.crypto.common.Bytes.utf8;
import static com.org.learning.crypto.symmetric.chacha20.ChaCha20FromScratchTest.SUNSCREEN;
import static com.org.learning.crypto.symmetric.chacha20.ChaCha20Poly1305FromScratchTest.AAD;
import static com.org.learning.crypto.symmetric.chacha20.ChaCha20Poly1305FromScratchTest.KEY;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class XChaCha20Poly1305Test {

    @Test
    @DisplayName("draft-irtf-cfrg-xchacha-03 Appendix A.3.1 test vector")
    void matchesTheDraftTestVector() {
        // given
        byte[] nonce = fromHex("404142434445464748494a4b4c4d4e4f5051525354555657");
        byte[] expected = fromHex("""
                bd6d179d3e83d43b9576579493c0e939572a1700252bfaccbed2902c21396cbb
                731c7f1b0b4aa6440bf3a82f4eda7e39ae64c6708c54c216cb96b72e1213b452
                2f8c9ba40db5d945b11b69b982c1bb9e3f3fac2bc369488f76b2383565d3fff9
                21f9664c97637da9768812f615c68b13b52e
                c0875924c1c7987947deafd8780acf49""");

        // when / then
        assertThat(new XChaCha20Poly1305(KEY).encrypt(SUNSCREEN, AAD, nonce)).isEqualTo(expected);
        assertThat(new XChaCha20Poly1305(KEY).decrypt(Bytes.concat(nonce, expected), AAD)).isEqualTo(SUNSCREEN);
    }

    @Test
    void messageIsA24ByteNonceThenCiphertextThenTag() {
        byte[] message = new XChaCha20Poly1305(Bytes.random(32)).encrypt(new byte[50]);

        assertThat(message).hasSize(XChaCha20Poly1305.NONCE_LENGTH + 50 + ChaCha20Poly1305.TAG_LENGTH);
    }

    @Test
    @DisplayName("the first 16 nonce bytes pick a fresh subkey: no keystream reuse even when the last 8 match")
    void everyNonceByteMatters() {
        // given: two nonces that share the 8 bytes handed to the inner ChaCha20-Poly1305
        XChaCha20Poly1305 cipher = new XChaCha20Poly1305(Bytes.random(32));
        byte[] nonce = Bytes.random(24);
        byte[] neighbour = Bytes.withBitFlipped(nonce, 0);
        byte[] first = utf8("launch code 0000");
        byte[] second = utf8("launch code 7741");

        // when
        byte[] c1 = cipher.encrypt(first, new byte[0], nonce);
        byte[] c2 = cipher.encrypt(second, new byte[0], neighbour);

        // then
        assertThat(Bytes.xor(Arrays.copyOf(c1, first.length), Arrays.copyOf(c2, second.length)))
                .isNotEqualTo(Bytes.xor(first, second));
    }

    @Test
    void rejectsShortMessagesAndWrongKeys() {
        assertThatThrownBy(() -> new XChaCha20Poly1305(Bytes.random(32)).decrypt(new byte[39]))
                .isInstanceOf(CryptoException.class);
        assertThatThrownBy(() -> new XChaCha20Poly1305(new byte[24])).isInstanceOf(IllegalArgumentException.class);
    }
}
