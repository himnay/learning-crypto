package com.org.learning.crypto.symmetric.aes.ecb;

import com.org.learning.crypto.common.Bytes;
import com.org.learning.crypto.symmetric.aes.AesKeys;
import com.org.learning.crypto.symmetric.aes.cbc.AesCbc;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import javax.crypto.SecretKey;
import java.util.Arrays;
import java.util.List;

import static com.org.learning.crypto.common.Bytes.utf8;
import static com.org.learning.crypto.symmetric.aes.Sp80038a.ECB;
import static com.org.learning.crypto.symmetric.aes.Sp80038a.KEY;
import static com.org.learning.crypto.symmetric.aes.Sp80038a.PLAINTEXT;
import static org.assertj.core.api.Assertions.assertThat;

class AesEcbTest {

    private final SecretKey key = AesKeys.generate(128);
    private final AesEcb ecb = new AesEcb(key);

    @Test
    @DisplayName("NIST SP 800-38A F.1.1")
    void matchesSp80038a() {
        byte[] ciphertext = new AesEcb(AesKeys.of(KEY)).encrypt(PLAINTEXT);

        assertThat(Arrays.copyOf(ciphertext, 64)).isEqualTo(ECB);
        assertThat(ciphertext).hasSize(80); // block-aligned input still gets a whole block of PKCS#7 padding
    }

    @Test
    void equalPlaintextBlocksGiveEqualCiphertextBlocks() {
        byte[] ciphertext = ecb.encrypt(utf8("YELLOW SUBMARINE".repeat(3)));

        assertThat(block(ciphertext, 0)).isEqualTo(block(ciphertext, 1)).isEqualTo(block(ciphertext, 2));
    }

    @Test
    @DisplayName("cut and paste: swapped ciphertext blocks decrypt to swapped plaintext, no error")
    void blocksCanBeReorderedUndetected() {
        // given
        byte[] ciphertext = ecb.encrypt(utf8("from=bob........to=alice........")); // two 16-byte blocks

        // when: the attacker swaps the first two blocks
        byte[] swapped = Bytes.concat(block(ciphertext, 1), block(ciphertext, 0), block(ciphertext, 2));

        // then
        assertThat(Bytes.utf8String(ecb.decrypt(swapped))).isEqualTo("to=alice........from=bob........");
    }

    @Test
    @DisplayName("the ECB penguin: the picture survives ECB but not CBC")
    void thePictureSurvivesEcbButNotCbc() {
        // given
        List<String> picture = List.of(
                "          ",
                "   ####   ",
                "  #    #  ",
                "  ######  ",
                "          ");
        byte[] pixels = EcbPatternLeak.picture(picture);

        // when
        byte[] ecbCiphertext = ecb.encrypt(pixels);
        byte[] cbcMessage = new AesCbc(key).encrypt(pixels);
        byte[] cbcCiphertext = Arrays.copyOfRange(cbcMessage, 16, cbcMessage.length);

        // then
        assertThat(EcbPatternLeak.render(ecbCiphertext, 10, 5)).isEqualTo(picture);
        assertThat(EcbPatternLeak.render(cbcCiphertext, 10, 5)).isNotEqualTo(picture);
        assertThat(EcbPatternLeak.distinctBlocks(Arrays.copyOf(ecbCiphertext, 50 * 16))).isEqualTo(2);
        assertThat(EcbPatternLeak.distinctBlocks(Arrays.copyOf(cbcCiphertext, 50 * 16))).isEqualTo(50);
    }

    private static byte[] block(byte[] data, int index) {
        return Arrays.copyOfRange(data, 16 * index, 16 * index + 16);
    }
}
