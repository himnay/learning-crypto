package com.org.learning.crypto.hash.nonkeyed.sha3;

import com.org.learning.crypto.common.Bytes;
import org.bouncycastle.crypto.digests.KeccakDigest;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

import static org.assertj.core.api.Assertions.assertThat;

class Sha3Test {

    @ParameterizedTest(name = "{0}(\"{1}\")")
    @CsvSource({
            "SHA3_256, '', a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a",
            "SHA3_256, abc, 3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532",
            "SHA3_512, abc, b751850b1a57168a5693cd924b6b096e08f621827444f70d884f5d0240d2712e10e116e9192af3c91a7ec57647e3934057340b4cf408d5a56592f8274eec53f0"
    })
    @DisplayName("matches the FIPS 202 examples")
    void matchesFips202Examples(Sha3 variant, String input, String expected) {
        assertThat(variant.hex(Bytes.utf8(input))).isEqualTo(expected);
    }

    @Test
    @DisplayName("Ethereum's Keccak-256 is not SHA3-256: same sponge, different padding byte")
    void ethereumKeccak256DiffersFromSha3() {
        // given
        KeccakDigest keccak = new KeccakDigest(256);
        byte[] keccakOfEmpty = new byte[32];

        // when
        keccak.doFinal(keccakOfEmpty, 0);

        // then: Ethereum's well-known hash of empty input
        assertThat(Bytes.hex(keccakOfEmpty))
                .isEqualTo("c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470")
                .isNotEqualTo(Sha3.SHA3_256.hex(new byte[0]));
    }
}
