package com.org.learning.crypto.symmetric.tripledes;

import com.org.learning.crypto.common.Bytes;
import com.org.learning.crypto.symmetric.des.Des;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.Arrays;

import static com.org.learning.crypto.common.Bytes.fromHex;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class TripleDesTest {

    @Test
    @DisplayName("NIST SP 800-67 example (typo 'qufck' included, as in the standard)")
    void matchesSp80067Example() {
        // given
        byte[] key = fromHex("0123456789abcdef" + "23456789abcdef01" + "456789abcdef0123");
        byte[] plaintext = Bytes.utf8("The qufck brown fox jump");

        // when: three blocks, one at a time (ECB)
        byte[] ciphertext = new byte[0];
        for (int offset = 0; offset < plaintext.length; offset += 8) {
            byte[] block = Arrays.copyOfRange(plaintext, offset, offset + 8);
            ciphertext = Bytes.concat(ciphertext, TripleDes.encryptBlock(key, block));
        }

        // then
        assertThat(Bytes.hex(ciphertext)).isEqualTo("a826fd8ce53b855fcce21c8112256fe668d5c05dd9b6b900");
    }

    @Test
    @DisplayName("encrypt-decrypt-encrypt with K1 = K2 = K3 is single DES: the backwards-compatibility trick")
    void threeEqualKeysAreSingleDes() {
        byte[] k = fromHex("133457799bbcdff1");
        byte[] block = fromHex("0123456789abcdef");

        assertThat(TripleDes.encryptBlock(Bytes.concat(k, k, k), block))
                .isEqualTo(Des.encryptBlock(k, block))
                .isEqualTo(fromHex("85e813540f0ab405"));
    }

    @Test
    void usesAnEightByteIvAndEightByteBlocks() {
        assertThat(new TripleDes(Bytes.random(24)).encrypt(new byte[8])).hasSize(8 + 16);
    }

    @Test
    void keysAreExactly24Bytes() {
        assertThatThrownBy(() -> new TripleDes(new byte[16])).isInstanceOf(IllegalArgumentException.class);
    }
}
