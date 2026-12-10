package com.org.learning.crypto.hash.keyed.gmac;

import com.org.learning.crypto.common.Bytes;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;

class AesGmacTest {

    @Test
    @DisplayName("matches the NIST CAVP gcmEncryptExtIV128 vector with 16 bytes of AAD and no plaintext")
    void matchesNistCavp() {
        AesGmac gmac = new AesGmac(Bytes.fromHex("77be63708971c4e240d1cb79e8d77feb"));

        byte[] tag = gmac.tag(Bytes.fromHex("7a43ec1d9c0a5a78a0b16533a6213cab"), Bytes.fromHex("e0e00f19fed7ba0136a797f3"));

        assertThat(Bytes.hex(tag)).isEqualTo("209fcc8d3675ed938e9c7166709dd946");
    }

    @Test
    @DisplayName("GMAC of nothing under the zero key is the tag of GCM test case 1")
    void matchesGcmSpecTestCase1() {
        assertThat(Bytes.hex(new AesGmac(new byte[16]).tag(new byte[0], new byte[12])))
                .isEqualTo("58e2fccefa7e3061367f1d57a4e7455a");
    }

    @Test
    void aFreshNonceMakesEveryTagDifferentButAllVerify() {
        AesGmac gmac = new AesGmac(Bytes.random(32));
        byte[] message = Bytes.utf8("frame 7");

        byte[] first = gmac.tag(message);
        byte[] second = gmac.tag(message);

        assertThat(first).hasSize(28).isNotEqualTo(second);
        assertThat(gmac.verify(message, first)).isTrue();
        assertThat(gmac.verify(message, second)).isTrue();
        assertThat(gmac.verify(Bytes.utf8("frame 8"), first)).isFalse();
    }
}
