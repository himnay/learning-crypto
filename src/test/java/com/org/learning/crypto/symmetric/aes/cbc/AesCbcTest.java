package com.org.learning.crypto.symmetric.aes.cbc;

import com.org.learning.crypto.common.Bytes;
import com.org.learning.crypto.symmetric.aes.AesKeys;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.Arrays;

import static com.org.learning.crypto.common.Bytes.utf8;
import static com.org.learning.crypto.symmetric.aes.Sp80038a.CBC;
import static com.org.learning.crypto.symmetric.aes.Sp80038a.IV;
import static com.org.learning.crypto.symmetric.aes.Sp80038a.KEY;
import static com.org.learning.crypto.symmetric.aes.Sp80038a.PLAINTEXT;
import static org.assertj.core.api.Assertions.assertThat;

class AesCbcTest {

    private final AesCbc cbc = new AesCbc(AesKeys.generate(256));

    @Test
    @DisplayName("NIST SP 800-38A F.2.1")
    void matchesSp80038a() {
        byte[] ciphertext = new AesCbc(AesKeys.of(KEY)).encrypt(PLAINTEXT, IV);

        assertThat(Arrays.copyOf(ciphertext, 64)).isEqualTo(CBC);
    }

    @Test
    void messageIsTheIvFollowedByThePaddedCiphertext() {
        assertThat(cbc.encrypt(new byte[16])).hasSize(16 + 32);
        assertThat(cbc.encrypt(new byte[15])).hasSize(16 + 16);
    }

    @Test
    void chainingHidesRepeatedBlocks() {
        byte[] message = cbc.encrypt(utf8("YELLOW SUBMARINE".repeat(3)));

        assertThat(block(message, 1)).isNotEqualTo(block(message, 2));
        assertThat(block(message, 2)).isNotEqualTo(block(message, 3));
    }

    @Test
    @DisplayName("malleable: flipping IV bits rewrites the first plaintext block, and nothing notices")
    void flippingIvBitsRewritesTheFirstBlock() {
        // given: the attacker knows the first block reads "role=user;id=42;"
        byte[] message = cbc.encrypt(utf8("role=user;id=42;name=alice"));

        // when: XOR the IV under "user" with "user" ⊕ "root"
        byte[] difference = Bytes.xor(utf8("user"), utf8("root"));
        for (int i = 0; i < difference.length; i++) {
            message[5 + i] ^= difference[i];
        }

        // then
        assertThat(Bytes.utf8String(cbc.decrypt(message))).isEqualTo("role=root;id=42;name=alice");
    }

    @Test
    void aFlippedCiphertextBitGarblesItsBlockAndFlipsTheSameBitInTheNext() {
        // given
        byte[] plaintext = utf8("block one.......block two.......block three.....");
        byte[] message = cbc.encrypt(plaintext);

        // when: flip bit 0 of ciphertext block 1 (bytes 16..31 of the message)
        byte[] decrypted = cbc.decrypt(Bytes.withBitFlipped(message, 8 * 16));

        // then
        assertThat(block(decrypted, 0)).isNotEqualTo(block(plaintext, 0));
        assertThat(block(decrypted, 1)).isEqualTo(Bytes.withBitFlipped(block(plaintext, 1), 0));
        assertThat(block(decrypted, 2)).isEqualTo(block(plaintext, 2));
    }

    private static byte[] block(byte[] data, int index) {
        return Arrays.copyOfRange(data, 16 * index, 16 * index + 16);
    }
}
