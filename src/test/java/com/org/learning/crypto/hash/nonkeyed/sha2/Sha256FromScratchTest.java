package com.org.learning.crypto.hash.nonkeyed.sha2;

import com.org.learning.crypto.common.Bytes;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

import static org.assertj.core.api.Assertions.assertThat;

class Sha256FromScratchTest {

    private final Sha256FromScratch sha256 = new Sha256FromScratch();

    @Test
    @DisplayName("constants derived from prime roots equal the ones printed in FIPS 180-4")
    void derivedConstantsMatchTheStandard() {
        assertThat(Sha256FromScratch.INITIAL_STATE).containsExactly(
                0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19);
        assertThat(Sha256FromScratch.K).hasSize(64);
        assertThat(Sha256FromScratch.K[0]).isEqualTo(0x428a2f98);
        assertThat(Sha256FromScratch.K[1]).isEqualTo(0x71374491);
        assertThat(Sha256FromScratch.K[63]).isEqualTo(0xc67178f2);
    }

    @ParameterizedTest(name = "SHA-256(\"{0}\")")
    @CsvSource({
            "'', e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            "abc, ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
            "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq, 248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
    })
    void matchesFips180Examples(String input, String expected) {
        assertThat(sha256.hex(Bytes.utf8(input))).isEqualTo(expected);
    }

    @Test
    void matchesTheJdkForEveryLengthAcrossThePaddingBoundaries() {
        // 55 bytes is the longest message that fits one block with its padding; 56 needs two
        for (int length = 0; length <= 200; length++) {
            byte[] message = Bytes.random(length);
            assertThat(sha256.hash(message)).as("length %d", length).isEqualTo(Sha2.SHA_256.hash(message));
        }
    }

    @Test
    void paddingAlwaysEndsOnABlockBoundary() {
        assertThat(Sha256FromScratch.padding(0)).hasSize(64);
        assertThat(Sha256FromScratch.padding(55)).hasSize(9);  // 0x80 + the 8-byte length
        assertThat(Sha256FromScratch.padding(56)).hasSize(72); // spills into a second block
        assertThat(Sha256FromScratch.padding(3)).startsWith((byte) 0x80).endsWith(0, 0, 0, 0, 0, 0, 0, 24);
    }

    @Test
    @DisplayName("a digest is the full internal state: hashing can continue from it")
    void hashingCanContinueFromAPublishedDigest() {
        // given
        byte[] hidden = Bytes.utf8("only the server knows this part");
        byte[] glue = Sha256FromScratch.padding(hidden.length);
        byte[] more = Bytes.utf8("appended later");

        // when
        byte[] continued = Sha256FromScratch.continueFrom(sha256.hash(hidden), hidden.length + glue.length, more);

        // then
        assertThat(continued).isEqualTo(Sha2.SHA_256.hash(Bytes.concat(hidden, glue, more)));
    }
}
