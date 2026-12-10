package com.org.learning.crypto.hash.keyed.cmac;

import com.org.learning.crypto.common.Bytes;
import org.bouncycastle.crypto.engines.AESEngine;
import org.bouncycastle.crypto.macs.CMac;
import org.bouncycastle.crypto.params.KeyParameter;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

import java.util.Random;

import static org.assertj.core.api.Assertions.assertThat;

class AesCmacTest {

    private static final byte[] KEY = Bytes.fromHex("2b7e151628aed2a6abf7158809cf4f3c");
    private static final String M64 = "6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e51"
            + "30c81c46a35ce411e5fbc1191a0a52eff69f2445df4f9b17ad2b417be66c3710";

    @ParameterizedTest(name = "{0}-byte message")
    @CsvSource({
            "0, bb1d6929e95937287fa37d129b756746",
            "16, 070a16b46b4d4144f79bdd9dd04a287c",
            "40, dfa66747de9ae63030ca32611497c827",
            "64, 51f0bebf7e3b9d92fc49741779363cfe"
    })
    @DisplayName("matches RFC 4493 section 4: empty, one block, a partial last block, four blocks")
    void matchesRfc4493(int length, String expected) {
        byte[] message = Bytes.fromHex(M64.substring(0, 2 * length));

        assertThat(Bytes.hex(new AesCmac(KEY).tag(message))).isEqualTo(expected);
    }

    @Test
    @DisplayName("subkeys K1 and K2 from RFC 4493 section 4")
    void subkeysMatchRfc4493() {
        byte[] l = Bytes.fromHex("7df76b0c1ab899b33e42f047b91b546f"); // AES(K, 0¹²⁸)

        byte[] k1 = AesCmac.dbl(l);

        assertThat(Bytes.hex(k1)).isEqualTo("fbeed618357133667c85e08f7236a8de");
        assertThat(Bytes.hex(AesCmac.dbl(k1))).isEqualTo("f7ddac306ae266ccf90bc11ee46d513b");
    }

    @Test
    void matchesBouncyCastleForEveryLengthAndKeySize() {
        Random random = new Random(4493);
        for (int keyLength : new int[]{16, 24, 32}) {
            byte[] key = new byte[keyLength];
            random.nextBytes(key);
            for (int length = 0; length <= 70; length++) {
                byte[] message = new byte[length];
                random.nextBytes(message);

                assertThat(new AesCmac(key).tag(message)).isEqualTo(bouncyCastleCmac(key, message));
            }
        }
    }

    @Test
    @DisplayName("raw CBC-MAC: two known tags forge a third; CMAC refuses the same forgery")
    void cbcMacForgery() {
        // given: the key holder tags two one-block messages
        byte[] key = Bytes.random(16);
        byte[] m1 = Bytes.utf8("pay bob 10 EUR..");
        byte[] m2 = Bytes.utf8("pay eve 9999 EUR");
        byte[] t1 = CbcMacForgery.rawCbcMac(key, m1);
        byte[] t2 = CbcMacForgery.rawCbcMac(key, m2);

        // when: the attacker builds a new message from public values only
        byte[] forged = CbcMacForgery.forge(m1, t1, m2);

        // then: raw CBC-MAC accepts it with t2
        assertThat(CbcMacForgery.rawCbcMac(key, forged)).isEqualTo(t2);

        // and: the same trick against CMAC, using the tags CMAC hands out, fails
        AesCmac cmac = new AesCmac(key);
        byte[] forgedAgainstCmac = CbcMacForgery.forge(m1, cmac.tag(m1), m2);
        assertThat(cmac.verify(forgedAgainstCmac, cmac.tag(m2))).isFalse();
    }

    private static byte[] bouncyCastleCmac(byte[] key, byte[] message) {
        CMac cmac = new CMac(AESEngine.newInstance());
        cmac.init(new KeyParameter(key));
        cmac.update(message, 0, message.length);
        byte[] out = new byte[cmac.getMacSize()];
        cmac.doFinal(out, 0);
        return out;
    }
}
