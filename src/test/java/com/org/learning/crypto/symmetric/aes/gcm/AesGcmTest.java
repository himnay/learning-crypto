package com.org.learning.crypto.symmetric.aes.gcm;

import com.org.learning.crypto.common.Bytes;
import com.org.learning.crypto.common.CryptoException;
import com.org.learning.crypto.symmetric.aes.AesKeys;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import javax.crypto.AEADBadTagException;
import java.util.Arrays;

import static com.org.learning.crypto.common.Bytes.utf8;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class AesGcmTest {

    private final AesGcm gcm = new AesGcm(AesKeys.generate(256));

    @Test
    @DisplayName("GCM specification test cases 1 and 2 (McGrew and Viega): zero key, zero nonce")
    void matchesGcmSpecificationTestCases() {
        AesGcm zeroKey = new AesGcm(AesKeys.of(new byte[16]));

        assertThat(Bytes.hex(zeroKey.encrypt(new byte[0], new byte[0], new byte[12])))
                .isEqualTo("58e2fccefa7e3061367f1d57a4e7455a"); // empty plaintext: the tag alone
        assertThat(Bytes.hex(zeroKey.encrypt(new byte[16], new byte[0], new byte[12])))
                .isEqualTo("0388dace60b6a392f328c2b971b2fe78" + "ab6e47d42cec13bdf53a67b21257bddf");
    }

    @Test
    void messageIsNonceThenCiphertextThenTag() {
        assertThat(gcm.encrypt(new byte[100])).hasSize(12 + 100 + 16);
    }

    @Test
    void associatedDataIsAuthenticatedButNotEncrypted() {
        // given: the record id travels in the clear but is bound to the ciphertext
        byte[] message = gcm.encrypt(utf8("card ending 4242"), utf8("record=17"));

        // when / then
        assertThat(gcm.decrypt(message, utf8("record=17"))).asString().isEqualTo("card ending 4242");
        assertThatThrownBy(() -> gcm.decrypt(message, utf8("record=18")))
                .isInstanceOf(CryptoException.class)
                .hasCauseInstanceOf(AEADBadTagException.class);
    }

    @Test
    void theWrongKeyIsRejected() {
        byte[] message = gcm.encrypt(utf8("secret"));

        assertThatThrownBy(() -> new AesGcm(AesKeys.generate(256)).decrypt(message))
                .hasCauseInstanceOf(AEADBadTagException.class);
    }

    @Test
    @DisplayName("nonce reuse: the ciphertexts XOR to the plaintexts' XOR, like CTR")
    void reusedNonceLeaksTheXorOfThePlaintexts() {
        // given: a bug encrypts two messages under one key and one nonce
        byte[] nonce = Bytes.random(12);
        byte[] known = utf8("GET /index.html HTTP/1.1");
        byte[] secret = utf8("Cookie: session=7f3a9c21");

        // when
        byte[] c1 = gcm.encrypt(known, new byte[0], nonce);
        byte[] c2 = gcm.encrypt(secret, new byte[0], nonce);

        // then: strip the tags, XOR, and the known plaintext reveals the secret one
        byte[] xor = Bytes.xor(Arrays.copyOf(c1, known.length), Arrays.copyOf(c2, secret.length));
        assertThat(Bytes.utf8String(Bytes.xor(xor, known))).isEqualTo("Cookie: session=7f3a9c21");
    }
}
