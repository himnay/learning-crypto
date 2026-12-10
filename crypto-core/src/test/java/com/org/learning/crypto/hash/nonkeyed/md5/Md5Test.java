package com.org.learning.crypto.hash.nonkeyed.md5;

import com.org.learning.crypto.common.Bytes;
import com.org.learning.crypto.hash.nonkeyed.sha2.Sha2;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

import static com.org.learning.crypto.common.Bytes.fromHex;
import static org.assertj.core.api.Assertions.assertThat;

class Md5Test {

    private final Md5 md5 = new Md5();

    @ParameterizedTest(name = "MD5(\"{0}\")")
    @CsvSource({
            "'', d41d8cd98f00b204e9800998ecf8427e",
            "a, 0cc175b9c0f1b6a831c399e269772661",
            "abc, 900150983cd24fb0d6963f7d28e17f72",
            "message digest, f96b697d7cb7938d525a2f31aaf161d0",
            "abcdefghijklmnopqrstuvwxyz, c3fcd3d76192e4007dfb496cca67e13b"
    })
    @DisplayName("matches the RFC 1321 test suite")
    void matchesRfc1321TestSuite(String input, String expected) {
        assertThat(md5.hex(Bytes.utf8(input))).isEqualTo(expected);
    }

    @Test
    @DisplayName("collision: two different messages, one MD5 (Wang et al., 2004)")
    void wangCollisionPairSharesOneMd5() {
        // given: two 128-byte blocks that differ in 6 bits
        byte[] first = fromHex("""
                d131dd02c5e6eec4693d9a0698aff95c2fcab58712467eab4004583eb8fb7f89
                55ad340609f4b30283e488832571415a085125e8f7cdc99fd91dbdf280373c5b
                d8823e3156348f5bae6dacd436c919c6dd53e2b487da03fd02396306d248cda0
                e99f33420f577ee8ce54b67080a80d1ec69821bcb6a8839396f9652b6ff72a70""");
        byte[] second = fromHex("""
                d131dd02c5e6eec4693d9a0698aff95c2fcab50712467eab4004583eb8fb7f89
                55ad340609f4b30283e4888325f1415a085125e8f7cdc99fd91dbd7280373c5b
                d8823e3156348f5bae6dacd436c919c6dd53e23487da03fd02396306d248cda0
                e99f33420f577ee8ce54b67080280d1ec69821bcb6a8839396f965ab6ff72a70""");

        // when / then
        assertThat(Bytes.differingBits(first, second)).isEqualTo(6);
        assertThat(md5.hex(first))
                .isEqualTo(md5.hex(second))
                .isEqualTo("79054025255fb1a26e4bc422aef54eb4");
        assertThat(Sha2.SHA_256.hex(first)).isNotEqualTo(Sha2.SHA_256.hex(second));
    }
}
