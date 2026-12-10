package com.org.learning.crypto.symmetric.chacha20;

import com.org.learning.crypto.common.Bytes;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import javax.crypto.Cipher;
import javax.crypto.spec.ChaCha20ParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.security.GeneralSecurityException;
import java.util.Random;
import java.util.stream.IntStream;

import static com.org.learning.crypto.common.Bytes.fromHex;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/** Known answers from RFC 8439 and draft-irtf-cfrg-xchacha-03. */
class ChaCha20FromScratchTest {

    /** The plaintext RFC 8439 uses in its encryption and AEAD examples (114 bytes). */
    static final byte[] SUNSCREEN = Bytes.utf8("Ladies and Gentlemen of the class of '99: "
            + "If I could offer you only one tip for the future, sunscreen would be it.");

    /** 00 01 02 ... 1f, the key of the RFC 8439 block and encryption examples. */
    static final byte[] COUNTING_KEY = counting(0x00);

    @Test
    @DisplayName("RFC 8439 §2.1.1: the quarter round")
    void quarterRoundMatchesRfc8439() {
        int[] x = {0x11111111, 0x01020304, 0x9b8d6f43, 0x01234567};

        ChaCha20FromScratch.quarterRound(x, 0, 1, 2, 3);

        assertThat(x).containsExactly(0xea2a92f4, 0xcb1cf8ce, 0x4581472e, 0x5881c4bb);
    }

    @Test
    @DisplayName("RFC 8439 §2.3.2: one 64-byte keystream block")
    void blockMatchesRfc8439() {
        byte[] block = ChaCha20FromScratch.block(COUNTING_KEY, 1, fromHex("000000090000004a00000000"));

        assertThat(Bytes.hex(block)).isEqualTo(
                "10f1e7e4d13b5915500fdd1fa32071c4c7d1f4c733c068030422aa9ac3d46c4e"
                        + "d2826446079faa0914c2d705d98b02a2b5129cd1de164eb9cbd083e8a2503c4e");
    }

    @Test
    @DisplayName("RFC 8439 §2.4.2: encrypting the sunscreen text")
    void encryptionMatchesRfc8439() {
        // given
        byte[] nonce = fromHex("000000000000004a00000000");
        byte[] expected = fromHex("""
                6e2e359a2568f98041ba0728dd0d6981e97e7aec1d4360c20a27afccfd9fae0b
                f91b65c5524733ab8f593dabcd62b3571639d624e65152ab8f530c359f0861d8
                07ca0dbf500d6a6156a38e088a22b65e52bc514d16ccf806818ce91ab7793736
                5af90bbf74a35be6b40b8eedf2785e42874d""");

        // when / then: XOR with the same keystream both encrypts and decrypts
        assertThat(ChaCha20FromScratch.xor(COUNTING_KEY, 1, nonce, SUNSCREEN)).isEqualTo(expected);
        assertThat(ChaCha20FromScratch.xor(COUNTING_KEY, 1, nonce, expected)).isEqualTo(SUNSCREEN);
    }

    @Test
    void producesExactlyWhatTheJdkProduces() throws GeneralSecurityException {
        Random random = new Random(1);
        for (int length = 0; length <= 300; length += 13) {
            byte[] key = Bytes.random(32);
            byte[] nonce = Bytes.random(12);
            int counter = random.nextInt(1_000);
            byte[] input = Bytes.random(length);

            Cipher jdk = Cipher.getInstance("ChaCha20");
            jdk.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(key, "ChaCha20"), new ChaCha20ParameterSpec(nonce, counter));

            assertThat(ChaCha20FromScratch.xor(key, counter, nonce, input))
                    .as("length %d", length)
                    .isEqualTo(jdk.doFinal(input));
        }
    }

    @Test
    @DisplayName("HChaCha20 test vector from draft-irtf-cfrg-xchacha §2.2.1")
    void hChaCha20MatchesTheDraft() {
        byte[] subkey = ChaCha20FromScratch.hChaCha20(COUNTING_KEY, fromHex("000000090000004a0000000031415927"));

        assertThat(Bytes.hex(subkey)).isEqualTo("82413b4227b27bfed30e42508a877d73a0f9e4d58a74a853c12ec41326d3ecdc");
    }

    @Test
    void rejectsWrongKeyAndNonceSizes() {
        assertThatThrownBy(() -> ChaCha20FromScratch.block(new byte[16], 0, new byte[12]))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> ChaCha20FromScratch.block(new byte[32], 0, new byte[8]))
                .isInstanceOf(IllegalArgumentException.class);
    }

    /** 32 bytes counting up from {@code first}: the RFC test keys. */
    static byte[] counting(int first) {
        byte[] bytes = new byte[32];
        IntStream.range(0, 32).forEach(i -> bytes[i] = (byte) (first + i));
        return bytes;
    }
}
