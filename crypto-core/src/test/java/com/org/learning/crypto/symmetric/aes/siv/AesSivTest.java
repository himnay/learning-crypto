package com.org.learning.crypto.symmetric.aes.siv;

import com.org.learning.crypto.common.Bytes;
import com.org.learning.crypto.common.CryptoException;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class AesSivTest {

    @Test
    @DisplayName("RFC 5297 A.1: deterministic mode, one associated-data component")
    void rfc5297DeterministicExample() {
        AesSiv siv = new AesSiv(Bytes.fromHex("fffefdfcfbfaf9f8f7f6f5f4f3f2f1f0f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff"));
        byte[] ad = Bytes.fromHex("101112131415161718191a1b1c1d1e1f2021222324252627");
        byte[] plaintext = Bytes.fromHex("112233445566778899aabbccddee");

        byte[] sealed = siv.seal(plaintext, ad);

        assertThat(Bytes.hex(sealed)).isEqualTo("85632d07c6e8f37f950acd320a2ecc93" + "40c02b9690c4dc04daef7f6afe5c");
        assertThat(siv.open(sealed, ad)).isEqualTo(plaintext);
    }

    @Test
    @DisplayName("RFC 5297 A.2: nonce-based mode, the nonce is just the last associated-data component")
    void rfc5297NonceBasedExample() {
        AesSiv siv = new AesSiv(Bytes.fromHex("7f7e7d7c7b7a79787776757473727170404142434445464748494a4b4c4d4e4f"));
        byte[] ad1 = Bytes.fromHex("00112233445566778899aabbccddeeffdeaddadadeaddadaffeeddccbbaa99887766554433221100");
        byte[] ad2 = Bytes.fromHex("102030405060708090a0");
        byte[] nonce = Bytes.fromHex("09f911029d74e35bd84156c5635688c0");
        byte[] plaintext = Bytes.utf8("this is some plaintext to encrypt using SIV-AES");

        byte[] sealed = siv.seal(plaintext, ad1, ad2, nonce);

        assertThat(Bytes.hex(sealed)).isEqualTo("7bdb6e3b432667eb06f4d14bff2fbd0f"
                + "cb900f2fddbe404326601965c889bf17dba77ceb094fa663b7a3f748ba8af829ea64ad544a272e9c485b62a3fd5c0d");
        assertThat(siv.open(sealed, ad1, ad2, nonce)).isEqualTo(plaintext);
    }

    @Test
    @DisplayName("deterministic: an equal e-mail column value encrypts to an equal ciphertext, so it stays indexable")
    void equalInputsGiveEqualOutputs() {
        AesSiv siv = new AesSiv(Bytes.random(64));
        byte[] column = Bytes.utf8("users.email");

        byte[] first = siv.encrypt(Bytes.utf8("alice@example.com"), column);
        byte[] again = siv.encrypt(Bytes.utf8("alice@example.com"), column);
        byte[] other = siv.encrypt(Bytes.utf8("bob@example.com"), column);

        assertThat(first).isEqualTo(again).isNotEqualTo(other);
    }

    @Test
    void theOrderOfAssociatedDataComponentsMatters() {
        AesSiv siv = new AesSiv(Bytes.random(32));
        byte[] sealed = siv.seal(Bytes.utf8("x"), Bytes.utf8("a"), Bytes.utf8("b"));

        assertThatThrownBy(() -> siv.open(sealed, Bytes.utf8("b"), Bytes.utf8("a")))
                .isInstanceOf(CryptoException.class);
    }

    @Test
    void rejectsIllegalKeySizes() {
        assertThatThrownBy(() -> new AesSiv(new byte[16])).isInstanceOf(IllegalArgumentException.class);
    }
}
