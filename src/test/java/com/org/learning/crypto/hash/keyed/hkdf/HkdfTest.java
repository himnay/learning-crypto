package com.org.learning.crypto.hash.keyed.hkdf;

import com.org.learning.crypto.common.Bytes;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.Arrays;
import java.util.stream.IntStream;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class HkdfTest {

    private static final byte[] IKM = filled(22, 0x0b);

    @Test
    @DisplayName("RFC 5869 test case 1: PRK and 42 bytes of OKM, by hand and through the JDK's KDF API")
    void rfc5869TestCase1() {
        byte[] salt = range(0x00, 13);
        byte[] info = range(0xf0, 10);
        String okm = "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865";

        assertThat(Bytes.hex(Hkdf.extract(salt, IKM)))
                .isEqualTo("077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5");
        assertThat(Bytes.hex(Hkdf.derive(salt, IKM, info, 42))).isEqualTo(okm);
        assertThat(Bytes.hex(Hkdf.withJdk(salt, IKM, info, 42))).isEqualTo(okm);
    }

    @Test
    @DisplayName("RFC 5869 test case 3: no salt and no info")
    void rfc5869TestCase3() {
        String okm = "8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d9d201395faa4b61a96c8";

        assertThat(Bytes.hex(Hkdf.extract(new byte[0], IKM)))
                .isEqualTo("19ef24a32c717b167f33a91d6f648bdf96596776afdb6377ac434c1c293ccb04");
        assertThat(Bytes.hex(Hkdf.derive(new byte[0], IKM, new byte[0], 42))).isEqualTo(okm);
        assertThat(Bytes.hex(Hkdf.withJdk(new byte[0], IKM, new byte[0], 42))).isEqualTo(okm);
    }

    @Test
    @DisplayName("one secret, many keys: a different info string gives an unrelated key")
    void infoSeparatesKeys() {
        byte[] secret = Bytes.random(32);
        byte[] salt = Bytes.random(32);

        byte[] clientKey = Hkdf.derive(salt, secret, Bytes.utf8("client write key"), 32);
        byte[] serverKey = Hkdf.derive(salt, secret, Bytes.utf8("server write key"), 32);

        assertThat(clientKey).isNotEqualTo(serverKey);
    }

    @Test
    void shorterOutputIsAPrefixOfLongerOutput() {
        byte[] prk = Bytes.random(32);

        assertThat(Hkdf.expand(prk, new byte[0], 16)).isEqualTo(Arrays.copyOf(Hkdf.expand(prk, new byte[0], 100), 16));
    }

    @Test
    void rejectsMoreThan255Blocks() {
        assertThatThrownBy(() -> Hkdf.expand(Bytes.random(32), new byte[0], 255 * 32 + 1))
                .isInstanceOf(IllegalArgumentException.class);
    }

    private static byte[] range(int first, int length) {
        byte[] bytes = new byte[length];
        IntStream.range(0, length).forEach(i -> bytes[i] = (byte) (first + i));
        return bytes;
    }

    private static byte[] filled(int length, int value) {
        byte[] bytes = new byte[length];
        Arrays.fill(bytes, (byte) value);
        return bytes;
    }
}
