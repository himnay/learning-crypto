package com.org.learning.crypto.hash.keyed.hmac;

import com.org.learning.crypto.common.Bytes;
import com.org.learning.crypto.hash.nonkeyed.md5.Md5;
import com.org.learning.crypto.hash.nonkeyed.sha1.Sha1;
import com.org.learning.crypto.hash.nonkeyed.sha2.Sha256FromScratch;
import org.junit.jupiter.api.Test;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.security.GeneralSecurityException;

import static com.org.learning.crypto.hash.keyed.hmac.HmacTest.TC1_DATA;
import static com.org.learning.crypto.hash.keyed.hmac.HmacTest.TC1_KEY;
import static com.org.learning.crypto.hash.keyed.hmac.HmacTest.TC2_DATA;
import static com.org.learning.crypto.hash.keyed.hmac.HmacTest.TC2_KEY;
import static com.org.learning.crypto.hash.keyed.hmac.HmacTest.TC6_DATA;
import static com.org.learning.crypto.hash.keyed.hmac.HmacTest.TC6_KEY;
import static org.assertj.core.api.Assertions.assertThat;

class HmacFromScratchTest {

    @Test
    void matchesRfc4231TestCases() {
        assertThat(Bytes.hex(HmacFromScratch.sha256(TC1_KEY).tag(TC1_DATA)))
                .isEqualTo("b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7");
        assertThat(Bytes.hex(HmacFromScratch.sha256(TC2_KEY).tag(TC2_DATA)))
                .isEqualTo("5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843");
        assertThat(Bytes.hex(HmacFromScratch.sha256(TC6_KEY).tag(TC6_DATA)))
                .isEqualTo("60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54");
        assertThat(Bytes.hex(HmacFromScratch.sha512(TC2_KEY).tag(TC2_DATA))).isEqualTo(
                "164b7a7bfcf819e2e395fbe73b56e0a387bd64222e831fd610270cd7ea250554"
                        + "9758bf75c05a994a6d034f65f8f0e6fdcaeab1a34d4a6b4b636e070a38bce737");
    }

    @Test
    void matchesTheJdkForKeysShorterAndLongerThanTheBlock() throws GeneralSecurityException {
        // keys of 1..200 bytes cross both the 64-byte (SHA-256) and the 128-byte (SHA-512) block size
        for (int keyLength = 1; keyLength <= 200; keyLength += 7) {
            byte[] key = Bytes.random(keyLength);
            byte[] message = Bytes.random(keyLength * 3);
            assertThat(HmacFromScratch.sha256(key).tag(message)).isEqualTo(jdk("HmacSHA256", key, message));
            assertThat(HmacFromScratch.sha512(key).tag(message)).isEqualTo(jdk("HmacSHA512", key, message));
        }
    }

    @Test
    void worksOverAnyHashIncludingTheFromScratchSha256() throws GeneralSecurityException {
        // given
        byte[] key = Bytes.random(32);
        byte[] message = Bytes.utf8("same construction, any hash");

        // when / then
        assertThat(new HmacFromScratch(new Sha256FromScratch(), 64, key).tag(message))
                .isEqualTo(jdk("HmacSHA256", key, message));
        assertThat(new HmacFromScratch(new Sha1(), 64, key).tag(message)).isEqualTo(jdk("HmacSHA1", key, message));
        assertThat(new HmacFromScratch(new Md5(), 64, key).tag(message)).isEqualTo(jdk("HmacMD5", key, message));
    }

    private static byte[] jdk(String algorithm, byte[] key, byte[] message) throws GeneralSecurityException {
        Mac mac = Mac.getInstance(algorithm);
        mac.init(new SecretKeySpec(key, algorithm));
        return mac.doFinal(message);
    }
}
