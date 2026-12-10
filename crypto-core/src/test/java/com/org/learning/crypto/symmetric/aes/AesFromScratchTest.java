package com.org.learning.crypto.symmetric.aes;

import com.org.learning.crypto.common.Bytes;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

import javax.crypto.Cipher;
import javax.crypto.spec.SecretKeySpec;
import java.security.GeneralSecurityException;
import java.util.HashSet;
import java.util.List;
import java.util.Random;
import java.util.Set;

import static com.org.learning.crypto.common.Bytes.fromHex;
import static org.assertj.core.api.Assertions.assertThat;

class AesFromScratchTest {

    @Test
    void derivedSboxMatchesTheTableInFips197() {
        assertThat(AesFromScratch.sbox(0x00)).isEqualTo(0x63);
        assertThat(AesFromScratch.sbox(0x01)).isEqualTo(0x7c);
        assertThat(AesFromScratch.sbox(0x53)).isEqualTo(0xed);
        assertThat(AesFromScratch.sbox(0xff)).isEqualTo(0x16);
    }

    @Test
    void sboxIsAPermutationWithNoFixedPoints() {
        Set<Integer> outputs = new HashSet<>();
        for (int x = 0; x < 256; x++) {
            outputs.add(AesFromScratch.sbox(x));
            assertThat(AesFromScratch.sbox(x)).isNotEqualTo(x);
        }
        assertThat(outputs).hasSize(256);
    }

    @Test
    @DisplayName("key expansion matches FIPS 197 Appendix A.1")
    void keyExpansionMatchesFips197() {
        AesFromScratch aes = new AesFromScratch(fromHex("2b7e151628aed2a6abf7158809cf4f3c"));

        assertThat(aes.roundKeyWord(4)).isEqualTo(0xa0fafe17);
        assertThat(aes.roundKeyWord(43)).isEqualTo(0xb6630ca6);
    }

    @Test
    @DisplayName("round-by-round example from FIPS 197 Appendix B")
    void roundByRoundExampleFromFips197() {
        // given
        AesFromScratch aes = new AesFromScratch(fromHex("2b7e151628aed2a6abf7158809cf4f3c"));

        // when
        List<byte[]> states = aes.encryptRounds(fromHex("3243f6a8885a308d313198a2e0370734"));

        // then
        assertThat(states).hasSize(11);
        assertThat(Bytes.hex(states.getFirst())).isEqualTo("193de3bea0f4e22b9ac68d2ae9f84808"); // input ⊕ key
        assertThat(Bytes.hex(states.getLast())).isEqualTo("3925841d02dc09fbdc118597196a0b32");
    }

    @ParameterizedTest(name = "AES-{2}")
    @CsvSource({
            "000102030405060708090a0b0c0d0e0f, 69c4e0d86a7b0430d8cdb78070b4c55a, 128, 10",
            "000102030405060708090a0b0c0d0e0f1011121314151617, dda97ca4864cdfe06eaf70a0ec0d7191, 192, 12",
            "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f, 8ea2b7ca516745bfeafc49904b496089, 256, 14"
    })
    @DisplayName("FIPS 197 Appendix C examples, both directions")
    void matchesFips197AppendixC(String key, String expected, int bits, int rounds) {
        // given
        AesFromScratch aes = new AesFromScratch(fromHex(key));
        byte[] plaintext = fromHex("00112233445566778899aabbccddeeff");

        // when / then
        assertThat(aes.rounds()).isEqualTo(rounds);
        assertThat(Bytes.hex(aes.encryptBlock(plaintext))).isEqualTo(expected);
        assertThat(aes.decryptBlock(fromHex(expected))).isEqualTo(plaintext);
    }

    @Test
    void matchesTheJdkForRandomKeysAndBlocks() throws GeneralSecurityException {
        Cipher jdk = Cipher.getInstance("AES/ECB/NoPadding");
        for (int i = 0; i < 300; i++) {
            byte[] key = Bytes.random(16 + 8 * (i % 3));
            byte[] block = Bytes.random(16);
            jdk.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(key, "AES"));
            AesFromScratch aes = new AesFromScratch(key);
            assertThat(aes.encryptBlock(block)).isEqualTo(jdk.doFinal(block));
            assertThat(aes.decryptBlock(aes.encryptBlock(block))).isEqualTo(block);
        }
    }

    @Test
    @DisplayName("diffusion: one flipped input bit touches every byte after two rounds")
    void oneFlippedBitSpreadsToTheWholeStateInTwoRounds() {
        Random random = new Random(7); // seeded: a reproducible statistic, not a key
        double afterRound1 = 0;
        double afterRound2 = 0;
        int trials = 200;
        for (int i = 0; i < trials; i++) {
            byte[] key = new byte[16];
            byte[] block = new byte[16];
            random.nextBytes(key);
            random.nextBytes(block);
            AesFromScratch aes = new AesFromScratch(key);
            List<byte[]> original = aes.encryptRounds(block);
            List<byte[]> flipped = aes.encryptRounds(Bytes.withBitFlipped(block, random.nextInt(128)));
            afterRound1 += Bytes.differingBits(original.get(1), flipped.get(1));
            afterRound2 += Bytes.differingBits(original.get(2), flipped.get(2));
        }
        assertThat(afterRound1 / trials).isLessThan(32);         // one column of 4 bytes affected
        assertThat(afterRound2 / trials).isBetween(56.0, 72.0);  // all 16 bytes: about half of 128 bits
    }
}
