package com.org.learning.crypto.hash.nonkeyed.blake2;

import com.org.learning.crypto.common.Bytes;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class Blake2Test {

    @Test
    @DisplayName("BLAKE2b-512(\"abc\") from RFC 7693 Appendix A")
    void blake2b512MatchesRfc7693() {
        assertThat(new Blake2b().hex(Bytes.utf8("abc"))).isEqualTo(
                "ba80a53f981c4d0d6a2797b69f12f6e94c212f14685ac4b74b12bb6fdbffa2d1"
                        + "7d87c5392aab792dc252d5de4533cc9518d38aa8dbf1925ab92386edd4009923");
    }

    @Test
    void blake2b512OfEmptyInput() {
        assertThat(new Blake2b().hex(new byte[0])).isEqualTo(
                "786a02f742015903c6c6fd852552d272912f4740e15847618a86e217f71f5419"
                        + "d25e1031afee585313896444934eb04b903a685b1448b755d56f701afe9be2ce");
    }

    @Test
    void blake2b256IsItsOwnFunctionNotATruncation() {
        // the digest length is a parameter of the hash, so BLAKE2b-256 is not the first half of BLAKE2b-512
        String blake2b256 = new Blake2b(32).hex(Bytes.utf8("abc"));

        assertThat(blake2b256).isEqualTo("bddd813c634239723171ef3fee98579b94964e3bb1cb3e427262c8c068d52319");
        assertThat(new Blake2b().hex(Bytes.utf8("abc"))).doesNotStartWith(blake2b256);
    }

    @Test
    @DisplayName("BLAKE2s-256(\"abc\") from RFC 7693 Appendix B")
    void blake2s256MatchesRfc7693() {
        assertThat(new Blake2s().hex(Bytes.utf8("abc")))
                .isEqualTo("508c5e8c327c14e2e1a72ba34eeb452f37458b209ed63a294d999b4c86675982");
    }

    @Test
    void rejectsIllegalSizes() {
        assertThatThrownBy(() -> new Blake2b(65)).isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> new Blake2s(33)).isInstanceOf(IllegalArgumentException.class);
    }
}
