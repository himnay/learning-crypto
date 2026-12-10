package com.org.learning.crypto.hash.keyed.hmac;

import com.org.learning.crypto.common.Bytes;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.Arrays;

import static com.org.learning.crypto.common.Bytes.utf8;
import static com.org.learning.crypto.hash.keyed.hmac.Hmac.Algorithm.HMAC_SHA256;
import static com.org.learning.crypto.hash.keyed.hmac.Hmac.Algorithm.HMAC_SHA512;
import static org.assertj.core.api.Assertions.assertThat;

/** Known answers from RFC 4231, the HMAC-SHA-2 test cases. */
class HmacTest {

    static final byte[] TC1_KEY = filled(20, 0x0b);
    static final byte[] TC1_DATA = utf8("Hi There");
    static final byte[] TC2_KEY = utf8("Jefe");
    static final byte[] TC2_DATA = utf8("what do ya want for nothing?");
    static final byte[] TC6_KEY = filled(131, 0xaa); // longer than the 64-byte block: hashed first
    static final byte[] TC6_DATA = utf8("Test Using Larger Than Block-Size Key - Hash Key First");

    @Test
    @DisplayName("RFC 4231 test case 1")
    void testCase1() {
        assertThat(Bytes.hex(new Hmac(HMAC_SHA256, TC1_KEY).tag(TC1_DATA)))
                .isEqualTo("b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7");
        assertThat(Bytes.hex(new Hmac(HMAC_SHA512, TC1_KEY).tag(TC1_DATA))).isEqualTo(
                "87aa7cdea5ef619d4ff0b4241a1d6cb02379f4e2ce4ec2787ad0b30545e17cde"
                        + "daa833b7d6b8a702038b274eaea3f4e4be9d914eeb61f1702e696c203a126854");
    }

    @Test
    @DisplayName("RFC 4231 test case 2: a short key")
    void testCase2() {
        assertThat(Bytes.hex(new Hmac(HMAC_SHA256, TC2_KEY).tag(TC2_DATA)))
                .isEqualTo("5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843");
        assertThat(Bytes.hex(new Hmac(HMAC_SHA512, TC2_KEY).tag(TC2_DATA))).isEqualTo(
                "164b7a7bfcf819e2e395fbe73b56e0a387bd64222e831fd610270cd7ea250554"
                        + "9758bf75c05a994a6d034f65f8f0e6fdcaeab1a34d4a6b4b636e070a38bce737");
    }

    @Test
    @DisplayName("RFC 4231 test case 6: a key longer than the block size")
    void testCase6() {
        assertThat(Bytes.hex(new Hmac(HMAC_SHA256, TC6_KEY).tag(TC6_DATA)))
                .isEqualTo("60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54");
    }

    @Test
    void verifyAcceptsOnlyTheRightKeyAndMessage() {
        // given
        Hmac hmac = new Hmac(HMAC_SHA256, Hmac.newKey(HMAC_SHA256));
        byte[] message = utf8("GET /api/orders?id=7");
        byte[] tag = hmac.tag(message);

        // when / then
        assertThat(hmac.verify(message, tag)).isTrue();
        assertThat(hmac.verify(utf8("GET /api/orders?id=8"), tag)).isFalse();
        assertThat(hmac.verify(message, Bytes.withBitFlipped(tag, 0))).isFalse();
        assertThat(new Hmac(HMAC_SHA256, Hmac.newKey(HMAC_SHA256)).verify(message, tag)).isFalse();
    }

    @Test
    void tagLengthIsTheHashLength() {
        for (Hmac.Algorithm algorithm : Hmac.Algorithm.values()) {
            byte[] tag = new Hmac(algorithm, Hmac.newKey(algorithm)).tag(utf8("x"));
            assertThat(tag).as(algorithm.jcaName()).hasSize(algorithm.tagLength());
        }
    }

    private static byte[] filled(int length, int value) {
        byte[] bytes = new byte[length];
        Arrays.fill(bytes, (byte) value);
        return bytes;
    }
}
