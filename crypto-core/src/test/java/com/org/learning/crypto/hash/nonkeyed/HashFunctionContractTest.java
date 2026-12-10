package com.org.learning.crypto.hash.nonkeyed;

import com.org.learning.crypto.common.Bytes;
import com.org.learning.crypto.hash.nonkeyed.blake2.Blake2b;
import com.org.learning.crypto.hash.nonkeyed.blake2.Blake2s;
import com.org.learning.crypto.hash.nonkeyed.blake3.Blake3;
import com.org.learning.crypto.hash.nonkeyed.keccak.Keccak256;
import com.org.learning.crypto.hash.nonkeyed.keccak.KeccakSponge;
import com.org.learning.crypto.hash.nonkeyed.md5.Md5;
import com.org.learning.crypto.hash.nonkeyed.ripemd160.Ripemd160;
import com.org.learning.crypto.hash.nonkeyed.sha1.Sha1;
import com.org.learning.crypto.hash.nonkeyed.sha2.Sha2;
import com.org.learning.crypto.hash.nonkeyed.sha2.Sha256FromScratch;
import com.org.learning.crypto.hash.nonkeyed.sha3.Sha3;
import com.org.learning.crypto.hash.nonkeyed.sm3.Sm3;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;

import java.util.Random;
import java.util.stream.Stream;

import static org.assertj.core.api.Assertions.assertThat;

/** The properties every cryptographic hash must have, checked for every hash in the repository. */
class HashFunctionContractTest {

    static Stream<Arguments> hashFunctions() {
        return Stream.<HashFunction>of(
                        new Md5(), new Sha1(), new Ripemd160(),
                        Sha2.SHA_224, Sha2.SHA_256, Sha2.SHA_384, Sha2.SHA_512, Sha2.SHA_512_224, Sha2.SHA_512_256,
                        new Sha256FromScratch(),
                        Sha3.SHA3_224, Sha3.SHA3_256, Sha3.SHA3_384, Sha3.SHA3_512,
                        KeccakSponge.sha3(256), KeccakSponge.keccak(256), new Keccak256(),
                        new Blake2b(), new Blake2b(32), new Blake2s(), new Blake3(), new Sm3())
                .map(hash -> Arguments.of(hash.algorithm(), hash));
    }

    @ParameterizedTest(name = "{0}")
    @MethodSource("hashFunctions")
    void sameInputAlwaysGivesTheSameDigest(String name, HashFunction hash) {
        // given
        byte[] message = Bytes.utf8("integrity check");

        // when / then
        assertThat(hash.hash(message)).isEqualTo(hash.hash(message.clone()));
    }

    @ParameterizedTest(name = "{0}")
    @MethodSource("hashFunctions")
    void digestLengthIsFixedWhateverTheInputSize(String name, HashFunction hash) {
        for (int size : new int[]{0, 1, 55, 64, 1_000, 100_000}) {
            assertThat(hash.hash(new byte[size])).hasSize(hash.digestLength());
        }
    }

    @ParameterizedTest(name = "{0}")
    @MethodSource("hashFunctions")
    void oneFlippedInputBitFlipsAboutHalfTheOutputBits(String name, HashFunction hash) {
        // given: the avalanche effect, averaged over many random messages
        Random random = new Random(42); // seeded: a reproducible statistic, not a key
        int trials = 200;
        double flippedFraction = 0;

        // when
        for (int i = 0; i < trials; i++) {
            byte[] message = new byte[64];
            random.nextBytes(message);
            byte[] neighbour = Bytes.withBitFlipped(message, random.nextInt(512));
            flippedFraction += Bytes.differingBits(hash.hash(message), hash.hash(neighbour))
                    / (hash.digestLength() * 8.0);
        }

        // then
        assertThat(flippedFraction / trials).isBetween(0.45, 0.55);
    }

    @ParameterizedTest(name = "{0}")
    @MethodSource("hashFunctions")
    void nearlyIdenticalInputsGiveUnrelatedDigests(String name, HashFunction hash) {
        assertThat(hash.hex(Bytes.utf8("pay alice 100"))).isNotEqualTo(hash.hex(Bytes.utf8("pay alice 900")));
    }
}
