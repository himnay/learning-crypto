package com.org.learning.crypto.hash.nonkeyed.ripemd160;

import com.org.learning.crypto.common.Bytes;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;

class Ripemd160Test {

    /** The example key from the Bitcoin wiki page "Technical background of version 1 Bitcoin addresses". */
    private static final byte[] PUBLIC_KEY =
            Bytes.fromHex("0250863ad64a87ae8a2fe83c1af1a8403cb53f53e486d8511dad8a04887e5b2352");
    private static final String ADDRESS = "1PMycacnJaSqwwJqjawXBErnLsZ7RkXUAs";

    @ParameterizedTest(name = "RIPEMD-160(\"{0}\")")
    @CsvSource({
            "'', 9c1185a5c5e9fc54612808977ee8f548b2258d31",
            "abc, 8eb208f7e05d987a9b044a8e98c6b087f15a0bfc",
            "message digest, 5d0689ef49d2fae572b881b123a85ffa21595f36"
    })
    @DisplayName("matches the examples published by the RIPEMD-160 authors")
    void matchesTheAuthorsExamples(String message, String expected) {
        assertThat(new Ripemd160().hex(Bytes.utf8(message))).isEqualTo(expected);
    }

    @Test
    void hash160IsRipemd160OfSha256() {
        assertThat(Bytes.hex(BitcoinAddress.hash160(PUBLIC_KEY))).isEqualTo("f54a5851e9372b87810a8e60cdd2e7cfd80b6e31");
    }

    @Test
    @DisplayName("builds the Bitcoin wiki's example address from its public key")
    void buildsTheWikiAddress() {
        assertThat(BitcoinAddress.fromPublicKey(PUBLIC_KEY)).isEqualTo(ADDRESS);
        assertThat(BitcoinAddress.isValid(ADDRESS)).isTrue();
    }

    @Test
    @DisplayName("the double-SHA-256 checksum catches a mistyped character")
    void checksumCatchesATypo() {
        String typo = ADDRESS.substring(0, 10) + "r" + ADDRESS.substring(11); // 'S' → 'r'

        assertThat(BitcoinAddress.isValid(typo)).isFalse();
        assertThat(BitcoinAddress.isValid(ADDRESS.replace('P', '0'))).as("0 is not in Base58").isFalse();
    }

    @Test
    void base58KeepsLeadingZeroBytesAsOnes() {
        byte[] data = Bytes.fromHex("0000ff");

        String encoded = BitcoinAddress.base58(data);

        assertThat(encoded).isEqualTo("115Q"); // 0xff = 255 = 4·58 + 23 → "5Q"
        assertThat(BitcoinAddress.decodeBase58(encoded)).isEqualTo(data);
    }
}
