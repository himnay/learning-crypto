package com.org.learning.crypto.hash.nonkeyed.keccak;

import com.org.learning.crypto.common.Bytes;
import com.org.learning.crypto.hash.nonkeyed.sha3.Sha3;
import com.org.learning.crypto.hash.nonkeyed.sha3.Shake;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.util.Random;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class KeccakTest {

    @Test
    @DisplayName("Keccak-256 of empty input is Ethereum's well-known empty hash")
    void keccak256OfEmptyInput() {
        assertThat(new Keccak256().hex(new byte[0]))
                .isEqualTo("c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470");
    }

    @Test
    @DisplayName("Keccak-256 and SHA3-256 differ only in one padding byte, and that changes everything")
    void keccak256IsNotSha3() {
        byte[] abc = Bytes.utf8("abc");

        assertThat(new Keccak256().hex(abc))
                .isEqualTo("4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45");
        assertThat(Sha3.SHA3_256.hex(abc))
                .isEqualTo("3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532");
    }

    @Test
    @DisplayName("the ERC-20 transfer function selector is a9059cbb")
    void erc20TransferSelector() {
        assertThat(Bytes.hex(Keccak256.functionSelector("transfer(address,uint256)"))).isEqualTo("a9059cbb");
    }

    @ParameterizedTest(name = "SHA3-{0}")
    @ValueSource(ints = {224, 256, 384, 512})
    @DisplayName("the from-scratch sponge matches the JDK's SHA-3 across block boundaries")
    void spongeMatchesJdkSha3(int bits) {
        Sha3 jdk = Sha3.valueOf("SHA3_" + bits);
        KeccakSponge sponge = KeccakSponge.sha3(bits);
        Random random = new Random(bits); // seeded: reproducible inputs, not keys

        for (int length = 0; length <= 300; length++) {
            byte[] message = new byte[length];
            random.nextBytes(message);
            assertThat(sponge.hash(message)).as("length %d", length).isEqualTo(jdk.hash(message));
        }
    }

    @Test
    void spongeMatchesBouncyCastleKeccak256() {
        Random random = new Random(7);
        for (int length = 0; length <= 300; length += 7) {
            byte[] message = new byte[length];
            random.nextBytes(message);
            assertThat(KeccakSponge.keccak(256).hash(message)).isEqualTo(new Keccak256().hash(message));
        }
    }

    @Test
    @DisplayName("SHA3-256 of 200 bytes of 0xA3 (the NIST example message that spans two blocks)")
    void nistTwoBlockExample() {
        byte[] message = new byte[200];
        java.util.Arrays.fill(message, (byte) 0xa3);

        assertThat(KeccakSponge.sha3(256).hex(message))
                .isEqualTo("79f38adec5c20307a98ef76e8324afbfd46cfd81b22e3973c65fa1bd9de31787");
    }

    @Test
    @DisplayName("SHAKE squeezes as much output as asked, re-permuting after every 168 or 136 bytes")
    void shakeSqueezesAnyLength() {
        assertThat(KeccakSponge.shake128(32).hex(Bytes.utf8("abc")))
                .isEqualTo("5881092dd818bf5cf8a3ddb793fbcba74097d5c526a6d35f97b83351940f2cc8");
        assertThat(KeccakSponge.shake256(64).hex(new byte[0])).isEqualTo(
                "46b9dd2b0ba88d13233b3feb743eeb243fcd52ea62b81b82b50c27646ed5762f"
                        + "d75dc4ddd8c0f200cb05019d67b592f6fc821c49479ab48640292eacb3b7c4be");
        byte[] message = Bytes.utf8("squeeze");
        assertThat(KeccakSponge.shake128(500).hash(message)).isEqualTo(Shake.SHAKE128.hash(message, 500));
    }

    @Test
    void rejectsUnknownDigestSizes() {
        assertThatThrownBy(() -> KeccakSponge.sha3(128)).isInstanceOf(IllegalArgumentException.class);
    }
}
