package com.org.learning.crypto.symmetric.chacha20;

import com.org.learning.crypto.common.Bytes;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.Arrays;

import static com.org.learning.crypto.common.Bytes.utf8;
import static com.org.learning.crypto.symmetric.chacha20.ChaCha20FromScratchTest.SUNSCREEN;
import static com.org.learning.crypto.symmetric.chacha20.ChaCha20Poly1305FromScratchTest.AAD;
import static com.org.learning.crypto.symmetric.chacha20.ChaCha20Poly1305FromScratchTest.KEY;
import static com.org.learning.crypto.symmetric.chacha20.ChaCha20Poly1305FromScratchTest.NONCE;
import static com.org.learning.crypto.symmetric.chacha20.ChaCha20Poly1305FromScratchTest.SEALED;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class ChaCha20Poly1305Test {

    @Test
    @DisplayName("the JDK's ChaCha20-Poly1305 matches RFC 8439 §2.8.2")
    void matchesRfc8439() {
        ChaCha20Poly1305 cipher = new ChaCha20Poly1305(KEY);

        assertThat(cipher.encrypt(SUNSCREEN, AAD, NONCE)).isEqualTo(SEALED);
        assertThat(cipher.decrypt(NONCE, SEALED, AAD)).isEqualTo(SUNSCREEN);
    }

    @Test
    void messageIsNonceThenCiphertextThenTag() {
        byte[] message = new ChaCha20Poly1305(Bytes.random(32)).encrypt(new byte[50]);

        assertThat(message).hasSize(ChaCha20Poly1305.NONCE_LENGTH + 50 + ChaCha20Poly1305.TAG_LENGTH);
    }

    @Test
    @DisplayName("nonce reuse: the ciphertexts XOR to the plaintexts' XOR, as with AES-GCM")
    void reusedNonceLeaksTheXorOfThePlaintexts() {
        // given
        ChaCha20Poly1305 cipher = new ChaCha20Poly1305(Bytes.random(32));
        byte[] nonce = Bytes.random(12);
        byte[] first = utf8("launch code 0000");
        byte[] second = utf8("launch code 7741");

        // when
        byte[] c1 = cipher.encrypt(first, new byte[0], nonce);
        byte[] c2 = cipher.encrypt(second, new byte[0], nonce);

        // then
        assertThat(Bytes.xor(Arrays.copyOf(c1, first.length), Arrays.copyOf(c2, second.length)))
                .isEqualTo(Bytes.xor(first, second));
    }

    @Test
    void keysAreExactly32Bytes() {
        assertThatThrownBy(() -> new ChaCha20Poly1305(new byte[16])).isInstanceOf(IllegalArgumentException.class);
    }
}
