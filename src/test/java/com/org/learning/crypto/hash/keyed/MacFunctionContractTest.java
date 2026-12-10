package com.org.learning.crypto.hash.keyed;

import com.org.learning.crypto.common.Bytes;
import com.org.learning.crypto.hash.keyed.blake2.Blake2bMac;
import com.org.learning.crypto.hash.keyed.blake2.Blake2sMac;
import com.org.learning.crypto.hash.keyed.blake3.Blake3Mac;
import com.org.learning.crypto.hash.keyed.cmac.AesCmac;
import com.org.learning.crypto.hash.keyed.gmac.AesGmac;
import com.org.learning.crypto.hash.keyed.hmac.Hmac;
import com.org.learning.crypto.hash.keyed.hmac.HmacFromScratch;
import com.org.learning.crypto.hash.keyed.kmac.Kmac;
import com.org.learning.crypto.hash.keyed.siphash.SipHash;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;

import java.util.function.Function;
import java.util.stream.Stream;

import static org.assertj.core.api.Assertions.assertThat;

/** What every keyed hash must do, checked for every MAC in the repository. */
class MacFunctionContractTest {

    /** A MAC and how to build one from a random key of the right size. */
    record Mac(String name, int keyLength, Function<byte[], MacFunction> withKey) {

        MacFunction withRandomKey() {
            return withKey.apply(Bytes.random(keyLength));
        }

        @Override
        public String toString() {
            return name;
        }
    }

    static Stream<Arguments> macs() {
        return Stream.of(
                        new Mac("HMAC-SHA256", 32, key -> new Hmac(Hmac.Algorithm.HMAC_SHA256, key)),
                        new Mac("HMAC-SHA512", 64, key -> new Hmac(Hmac.Algorithm.HMAC_SHA512, key)),
                        new Mac("HMAC-SHA256 (from scratch)", 32, HmacFromScratch::sha256),
                        new Mac("BLAKE2b-MAC", 32, Blake2bMac::new),
                        new Mac("BLAKE2s-MAC", 32, Blake2sMac::new),
                        new Mac("BLAKE3 keyed", 32, Blake3Mac::new),
                        new Mac("AES-CMAC", 16, AesCmac::new),
                        new Mac("AES-GMAC", 16, AesGmac::new),
                        new Mac("KMAC128", 32, key -> new Kmac(Kmac.Variant.KMAC128, key, "", 32)),
                        new Mac("KMAC256", 32, key -> new Kmac(Kmac.Variant.KMAC256, key, "", 64)),
                        new Mac("SipHash-2-4", 16, SipHash::sipHash24),
                        new Mac("SipHash-1-3", 16, SipHash::sipHash13))
                .map(mac -> Arguments.of(mac.name(), mac));
    }

    static Stream<Arguments> deterministicMacs() {
        return macs().filter(arguments -> !"AES-GMAC".equals(arguments.get()[0]));
    }

    @ParameterizedTest(name = "{0}")
    @MethodSource("macs")
    void verifiesItsOwnTag(String name, Mac mac) {
        MacFunction function = mac.withRandomKey();
        byte[] message = Bytes.utf8("deploy build 1234");

        assertThat(function.verify(message, function.tag(message))).isTrue();
    }

    @ParameterizedTest(name = "{0}")
    @MethodSource("macs")
    void rejectsAMessageWithOneBitChanged(String name, Mac mac) {
        MacFunction function = mac.withRandomKey();
        byte[] message = Bytes.utf8("deploy build 1234");
        byte[] tag = function.tag(message);

        for (int bit = 0; bit < message.length * 8; bit += 13) {
            assertThat(function.verify(Bytes.withBitFlipped(message, bit), tag)).as("bit %d", bit).isFalse();
        }
    }

    @ParameterizedTest(name = "{0}")
    @MethodSource("macs")
    void rejectsATagWithOneBitChanged(String name, Mac mac) {
        MacFunction function = mac.withRandomKey();
        byte[] message = Bytes.utf8("deploy build 1234");
        byte[] tag = function.tag(message);

        for (int bit = 0; bit < tag.length * 8; bit++) {
            assertThat(function.verify(message, Bytes.withBitFlipped(tag, bit))).as("bit %d", bit).isFalse();
        }
    }

    @ParameterizedTest(name = "{0}")
    @MethodSource("macs")
    @SuppressWarnings("unused")
    void aTagMadeWithAnotherKeyDoesNotVerify(String name, Mac mac) {
        byte[] message = Bytes.utf8("deploy build 1234");

        assertThat(mac.withRandomKey().verify(message, mac.withRandomKey().tag(message))).isFalse();
    }

    @ParameterizedTest(name = "{0}")
    @MethodSource("deterministicMacs")
    void sameKeyAndMessageGiveTheSameTag(String name, Mac mac) {
        MacFunction function = mac.withRandomKey();
        byte[] message = Bytes.utf8("deploy build 1234");

        assertThat(function.tag(message)).isEqualTo(function.tag(message.clone()));
    }
}
