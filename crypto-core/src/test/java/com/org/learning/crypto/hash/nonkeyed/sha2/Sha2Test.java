package com.org.learning.crypto.hash.nonkeyed.sha2;

import com.org.learning.crypto.common.Bytes;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;

import static org.assertj.core.api.Assertions.assertThat;

class Sha2Test {

    @ParameterizedTest(name = "{0}(\"abc\")")
    @CsvSource({
            "SHA_224, 23097d223405d8228642a477bda255b32aadbce4bda0b3f7e36c9da7",
            "SHA_256, ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
            "SHA_384, cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed8086072ba1e7cc2358baeca134c825a7",
            "SHA_512, ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f",
            "SHA_512_224, 4634270f707b6a54daae7530460842e20e37ed265ceee9a43e8924aa",
            "SHA_512_256, 53048e2681941ef99b2e29b76b4c7dabe4c2d0c634fc6d46e0e2f13107e7af23"
    })
    @DisplayName("every variant matches its FIPS 180-4 \"abc\" example")
    void everyVariantMatchesItsAbcExample(Sha2 variant, String expected) {
        assertThat(variant.hex(Bytes.utf8("abc"))).isEqualTo(expected);
    }

    @Test
    void sha256OfEmptyInput() {
        assertThat(Sha2.SHA_256.hex(new byte[0]))
                .isEqualTo("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
    }

    @Test
    void sha256OfOneMillionAs() {
        assertThat(Sha2.SHA_256.hex(Bytes.utf8("a".repeat(1_000_000))))
                .isEqualTo("cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0");
    }

    @Test
    void streamingAFileGivesTheSameDigestAsHashingItInMemory(@TempDir Path directory) throws IOException {
        // given: a file bigger than the 8 KiB read buffer
        byte[] content = Bytes.random(100_000);
        Path file = Files.write(directory.resolve("download.bin"), content);

        // when / then
        assertThat(Sha2.SHA_256.hash(file)).isEqualTo(Sha2.SHA_256.hash(content));
    }
}
