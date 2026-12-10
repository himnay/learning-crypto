package com.org.learning.crypto.hash.keyed.kmac;

import com.org.learning.crypto.common.Bytes;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

import java.util.Arrays;
import java.util.stream.IntStream;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/** The six KMAC samples NIST publishes for SP 800-185 (cross-checked with OpenSSL 3.5's KMAC). */
class KmacTest {

    private static final byte[] KEY = range(0x40, 32);
    private static final String TAGGED = "My Tagged Application";

    @ParameterizedTest(name = "sample {0}: {1}, {2}-byte message, S = \"{3}\"")
    @CsvSource({
            "1, KMAC128, 4, '', 32, e5780b0d3ea6f7d3a429c5706aa43a00fadbd7d49628839e3187243f456ee14e",
            "2, KMAC128, 4, " + TAGGED + ", 32, 3b1fba963cd8b0b59e8c1a6d71888b7143651af8ba0a7070c0979e2811324aa5",
            "3, KMAC128, 200, " + TAGGED + ", 32, 1f5b4e6cca02209e0dcb5ca635b89a15e271ecc760071dfd805faa38f9729230",
            "4, KMAC256, 4, " + TAGGED + ", 64, 20c570c31346f703c9ac36c61c03cb64c3970d0cfc787e9b79599d273a68d2f7"
                    + "f69d4cc3de9d104a351689f27cf6f5951f0103f33f4f24871024d9c27773a8dd",
            "5, KMAC256, 200, '', 64, 75358cf39e41494e949707927cee0af20a3ff553904c86b08f21cc414bcfd691"
                    + "589d27cf5e15369cbbff8b9a4c2eb17800855d0235ff635da82533ec6b759b69",
            "6, KMAC256, 200, " + TAGGED + ", 64, b58618f71f92e1d56c1b8c55ddd7cd188b97b4ca4d99831eb2699a837da2e4d9"
                    + "70fbacfde50033aea585f1a2708510c32d07880801bd182898fe476876fc8965"
    })
    void matchesNistSamples(int sample, Kmac.Variant variant, int messageLength, String customization,
                            int tagLength, String expected) {
        Kmac kmac = new Kmac(variant, KEY, customization, tagLength);

        assertThat(Bytes.hex(kmac.tag(range(0, messageLength)))).isEqualTo(expected);
    }

    @Test
    @DisplayName("the customization string separates uses of one key")
    void customizationSeparatesDomains() {
        byte[] message = Bytes.utf8("user=42");

        assertThat(new Kmac(Kmac.Variant.KMAC256, KEY, "session", 32).tag(message))
                .isNotEqualTo(new Kmac(Kmac.Variant.KMAC256, KEY, "cookie", 32).tag(message));
    }

    @Test
    @DisplayName("the output length is hashed in: a short tag is not a prefix of a long one")
    void outputLengthIsBoundIntoTheTag() {
        byte[] message = Bytes.utf8("user=42");

        byte[] short32 = new Kmac(Kmac.Variant.KMAC128, KEY, "", 32).tag(message);
        byte[] long64 = new Kmac(Kmac.Variant.KMAC128, KEY, "", 64).tag(message);

        assertThat(Arrays.copyOf(long64, 32)).isNotEqualTo(short32);
    }

    @Test
    void rejectsKeysShorterThanTheSecurityLevel() {
        assertThatThrownBy(() -> new Kmac(Kmac.Variant.KMAC256, new byte[16], "", 32))
                .isInstanceOf(IllegalArgumentException.class);
    }

    private static byte[] range(int first, int length) {
        byte[] bytes = new byte[length];
        IntStream.range(0, length).forEach(i -> bytes[i] = (byte) (first + i));
        return bytes;
    }
}
