package com.org.learning.crypto.symmetric.salsa20;

import com.org.learning.crypto.common.Bytes;
import com.org.learning.crypto.common.CryptoException;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class XSalsa20Poly1305Test {

    private static final byte[] KEY = Bytes.fromHex("1b27556473e985d462cd51197a9a46c76009549eac6474f206c4ee0844f68389");
    private static final byte[] NONCE = Bytes.fromHex("69696ee955b62b73cd62bda875fc73d68219e0036b7a0b37");
    private static final byte[] MESSAGE = Bytes.fromHex(
            "be075fc53c81f2d5cf141316ebeb0c7b5228c52a4c62cbd44b66849b64244ffce5ecbaaf33bd751a1ac728d45e6c6129"
                    + "6cdc3c01233561f41db66cce314adb310e3be8250c46f06dceea3a7fa1348057e2f6556ad6b1318a024a838f21af1fde"
                    + "048977eb48f59ffd4924ca1c60902e52f0a089bc76897040e082f937763848645e0705");

    @Test
    @DisplayName("matches NaCl's secretbox test vector (and libsodium 1.0.18's crypto_secretbox_easy)")
    void matchesNaclSecretbox() {
        byte[] sealed = new XSalsa20Poly1305(KEY).seal(MESSAGE, NONCE);

        assertThat(Bytes.hex(sealed)).isEqualTo("f3ffc7703f9400e52a7dfb4b3d3305d9"
                + "8e993b9f48681273c29650ba32fc76ce48332ea7164d96a4476fb8c531a1186ac0dfc17c98dce87b4da7f011ec48c972"
                + "71d2c20f9b928fe2270d6fb863d51738b48eeee314a7cc8ab932164548e526ae90224368517acfeabd6bb3732bc0e9da"
                + "99832b61ca01b6de56244a9e88d5f9b37973f622a43d14a6599b1f654cb45a74e355a5");
    }

    @Test
    void roundTripsAndRejectsAnyChangedByte() {
        XSalsa20Poly1305 box = new XSalsa20Poly1305(Bytes.random(32));
        byte[] message = box.encrypt(Bytes.utf8("meet at noon"));

        assertThat(Bytes.utf8String(box.decrypt(message))).isEqualTo("meet at noon");
        for (int i = 0; i < message.length; i++) {
            byte[] tampered = Bytes.withBitFlipped(message, 8 * i);
            assertThatThrownBy(() -> box.decrypt(tampered)).as("byte %d", i).isInstanceOf(CryptoException.class);
        }
    }

    @Test
    void randomNoncesMakeEveryMessageDifferent() {
        XSalsa20Poly1305 box = new XSalsa20Poly1305(Bytes.random(32));

        assertThat(box.encrypt(Bytes.utf8("same"))).isNotEqualTo(box.encrypt(Bytes.utf8("same")));
    }
}
