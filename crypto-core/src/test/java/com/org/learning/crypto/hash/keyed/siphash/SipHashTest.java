package com.org.learning.crypto.hash.keyed.siphash;

import com.org.learning.crypto.common.Bytes;
import org.bouncycastle.crypto.params.KeyParameter;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

import java.util.Random;
import java.util.stream.IntStream;

import static org.assertj.core.api.Assertions.assertThat;

class SipHashTest {

    private static final byte[] KEY = range(16);

    /** From the reference vectors (vectors.h); the same values come out of libsodium and OpenSSL. */
    @ParameterizedTest(name = "{0}-byte message 00 01 02 ...")
    @CsvSource({
            "0, 310e0edd47db6f72",
            "8, 6224939a79f5f593",
            "15, e545be4961ca29a1",
            "63, 724506eb4c328a95"
    })
    void matchesReferenceVectors(int length, String expected) {
        assertThat(Bytes.hex(SipHash.sipHash24(KEY).tag(range(length)))).isEqualTo(expected);
    }

    @Test
    @DisplayName("the paper's worked example: SipHash-2-4 of 15 bytes is 0xa129ca6149be45e5")
    void papersExampleAsANumber() {
        assertThat(SipHash.sipHash24(KEY).hash64(range(15))).isEqualTo(0xa129ca6149be45e5L);
    }

    @Test
    void matchesBouncyCastleForBothVariants() {
        Random random = new Random(1324);
        for (int[] rounds : new int[][]{{2, 4}, {1, 3}}) {
            for (int length = 0; length < 64; length++) {
                byte[] key = new byte[16];
                byte[] message = new byte[length];
                random.nextBytes(key);
                random.nextBytes(message);

                org.bouncycastle.crypto.macs.SipHash reference =
                        new org.bouncycastle.crypto.macs.SipHash(rounds[0], rounds[1]);
                reference.init(new KeyParameter(key));
                reference.update(message, 0, message.length);

                assertThat(new SipHash(key, rounds[0], rounds[1]).hash64(message)).isEqualTo(reference.doFinal());
            }
        }
    }

    @Test
    @DisplayName("a different secret key sends the same table key to a different bucket")
    void bucketsDependOnTheSecretKey() {
        byte[] tableKey = Bytes.utf8("user:alice");
        int differentBuckets = 0;

        for (int process = 0; process < 100; process++) {
            long a = SipHash.sipHash13(Bytes.random(16)).hash64(tableKey);
            long b = SipHash.sipHash13(Bytes.random(16)).hash64(tableKey);
            if (Math.floorMod(a, 1024) != Math.floorMod(b, 1024)) {
                differentBuckets++;
            }
        }

        assertThat(differentBuckets).isGreaterThan(90);
    }

    private static byte[] range(int length) {
        byte[] bytes = new byte[length];
        IntStream.range(0, length).forEach(i -> bytes[i] = (byte) i);
        return bytes;
    }
}
