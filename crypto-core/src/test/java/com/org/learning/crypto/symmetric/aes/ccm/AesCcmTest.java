package com.org.learning.crypto.symmetric.aes.ccm;

import com.org.learning.crypto.common.Bytes;
import com.org.learning.crypto.common.CryptoException;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class AesCcmTest {

    private static final byte[] KEY = Bytes.fromHex("404142434445464748494a4b4c4d4e4f");

    @ParameterizedTest(name = "example {0}: {1}-byte tag")
    @CsvSource({
            "1, 4, 10111213141516, 0001020304050607, 20212223, 7162015b4dac255d",
            "2, 6, 1011121314151617, 000102030405060708090a0b0c0d0e0f, 202122232425262728292a2b2c2d2e2f, "
                    + "d2a1f0e051ea5f62081a7792073d593d1fc64fbfaccd",
            "3, 8, 101112131415161718191a1b, 000102030405060708090a0b0c0d0e0f10111213, "
                    + "202122232425262728292a2b2c2d2e2f3031323334353637, "
                    + "e3b201a9f5b71a7a9b1ceaeccd97e70b6176aad9a4428aa5484392fbc1b09951"
    })
    @DisplayName("matches NIST SP 800-38C Appendix C, in both directions")
    void matchesSp80038c(int example, int tagLength, String nonce, String associatedData, String plaintext,
                         String expected) {
        AesCcm ccm = new AesCcm(KEY, tagLength);

        byte[] sealed = ccm.encrypt(Bytes.fromHex(plaintext), Bytes.fromHex(associatedData), Bytes.fromHex(nonce));

        assertThat(Bytes.hex(sealed)).isEqualTo(expected);
        assertThat(Bytes.hex(ccm.decrypt(sealed, Bytes.fromHex(associatedData), Bytes.fromHex(nonce))))
                .isEqualTo(plaintext);
    }

    @Test
    void aShortTagIsStillCheckedInFull() {
        AesCcm ccm = new AesCcm(Bytes.random(16), 8);
        byte[] message = ccm.encrypt(Bytes.utf8("sensor 7: 21.5 C"));

        byte[] tampered = Bytes.withBitFlipped(message, 8 * (message.length - 1));

        assertThatThrownBy(() -> ccm.decrypt(tampered)).isInstanceOf(CryptoException.class);
    }

    @Test
    void rejectsIllegalTagLengths() {
        assertThatThrownBy(() -> new AesCcm(Bytes.random(16), 5)).isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> new AesCcm(Bytes.random(16), 18)).isInstanceOf(IllegalArgumentException.class);
    }
}
