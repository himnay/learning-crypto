package com.org.learning.crypto.symmetric.ascon;

import com.org.learning.crypto.common.Bytes;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

import static org.assertj.core.api.Assertions.assertThat;

/** Vectors from LWC_AEAD_KAT_128_128.txt in the reference implementation (github.com/ascon/ascon-c). */
class AsconAead128Test {

    private static final byte[] KEY = Bytes.fromHex("000102030405060708090a0b0c0d0e0f");
    private static final byte[] NONCE = Bytes.fromHex("101112131415161718191a1b1c1d1e1f");

    @ParameterizedTest(name = "Count = {0}")
    @CsvSource({
            "1, '', '', 4f9c278211bec9316bf68f46ee8b2ec6",
            "2, '', 30, cccb674fe18a09a285d6ab11b35675c0",
            "34, 20, '', e8dd576aba1cd3e6fc704de02aedb79588",
            "545, 202122232425262728292a2b2c2d2e2f, 303132333435363738393a3b3c3d3e3f, "
                    + "6373ebb28be97c9bac090cf399c13ef13abfc0d209e8f4844c90814d13f32c59",
            "1089, 202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f, "
                    + "303132333435363738393a3b3c3d3e3f404142434445464748494a4b4c4d4e4f, "
                    + "cb34d04660a66dbfbe9c856601f5b8aa51a499b55ac8f7fbefbc331a613ee9cdfd191750a47f211c0a15ed28173d7caa"
    })
    @DisplayName("matches the official known-answer tests (ciphertext ‖ tag)")
    void matchesOfficialKats(int count, String plaintext, String associatedData, String expected) {
        AsconAead128 ascon = new AsconAead128(KEY);

        byte[] sealed = ascon.encrypt(Bytes.fromHex(plaintext), Bytes.fromHex(associatedData), NONCE);

        assertThat(Bytes.hex(sealed)).isEqualTo(expected);
        assertThat(Bytes.hex(ascon.decrypt(Bytes.concat(NONCE, sealed), Bytes.fromHex(associatedData))))
                .isEqualTo(plaintext);
    }
}
