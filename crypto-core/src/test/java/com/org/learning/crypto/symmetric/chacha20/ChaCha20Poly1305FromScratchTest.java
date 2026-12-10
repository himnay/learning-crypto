package com.org.learning.crypto.symmetric.chacha20;

import com.org.learning.crypto.common.Bytes;
import com.org.learning.crypto.common.CryptoException;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import static com.org.learning.crypto.common.Bytes.fromHex;
import static com.org.learning.crypto.symmetric.chacha20.ChaCha20FromScratchTest.SUNSCREEN;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class ChaCha20Poly1305FromScratchTest {

    /** RFC 8439 §2.8.2 inputs. */
    static final byte[] KEY = ChaCha20FromScratchTest.counting(0x80);
    static final byte[] NONCE = fromHex("070000004041424344454647");
    static final byte[] AAD = fromHex("50515253c0c1c2c3c4c5c6c7");
    static final byte[] SEALED = fromHex("""
            d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d6
            3dbea45e8ca9671282fafb69da92728b1a71de0a9e060b2905d6a5b67ecd3b36
            92ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc
            3ff4def08e4b7a9de576d26586cec64b6116
            1ae10b594f09e26a7e902ecbd0600691""");

    @Test
    @DisplayName("RFC 8439 §2.8.2: the AEAD test vector, sealed and opened")
    void matchesRfc8439() {
        assertThat(ChaCha20Poly1305FromScratch.seal(KEY, NONCE, SUNSCREEN, AAD)).isEqualTo(SEALED);
        assertThat(ChaCha20Poly1305FromScratch.open(KEY, NONCE, SEALED, AAD)).isEqualTo(SUNSCREEN);
    }

    @Test
    void producesExactlyWhatTheJdkProduces() {
        for (int length = 0; length <= 200; length += 11) {
            byte[] key = Bytes.random(32);
            byte[] nonce = Bytes.random(12);
            byte[] plaintext = Bytes.random(length);
            byte[] aad = Bytes.random(length % 23);

            assertThat(ChaCha20Poly1305FromScratch.seal(key, nonce, plaintext, aad))
                    .as("length %d", length)
                    .isEqualTo(new ChaCha20Poly1305(key).encrypt(plaintext, aad, nonce));
        }
    }

    @Test
    void rejectsAnyFlippedBitAndTheWrongAssociatedData() {
        for (int bit = 0; bit < SEALED.length * 8; bit += 37) {
            byte[] tampered = Bytes.withBitFlipped(SEALED, bit);
            assertThatThrownBy(() -> ChaCha20Poly1305FromScratch.open(KEY, NONCE, tampered, AAD))
                    .isInstanceOf(CryptoException.class);
        }
        assertThatThrownBy(() -> ChaCha20Poly1305FromScratch.open(KEY, NONCE, SEALED, new byte[0]))
                .isInstanceOf(CryptoException.class);
    }

    @Test
    void rejectsAMessageShorterThanItsTag() {
        assertThatThrownBy(() -> ChaCha20Poly1305FromScratch.open(KEY, NONCE, new byte[15], AAD))
                .isInstanceOf(CryptoException.class);
    }
}
