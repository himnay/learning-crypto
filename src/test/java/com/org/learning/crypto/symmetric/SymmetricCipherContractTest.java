package com.org.learning.crypto.symmetric;

import com.org.learning.crypto.common.Bytes;
import com.org.learning.crypto.common.CryptoException;
import com.org.learning.crypto.symmetric.aes.AesKeys;
import com.org.learning.crypto.symmetric.aes.cbc.AesCbc;
import com.org.learning.crypto.symmetric.aes.ccm.AesCcm;
import com.org.learning.crypto.symmetric.aes.siv.AesSiv;
import com.org.learning.crypto.symmetric.ascon.AsconAead128;
import com.org.learning.crypto.symmetric.camellia.Camellia;
import com.org.learning.crypto.symmetric.salsa20.XSalsa20Poly1305;
import com.org.learning.crypto.symmetric.sm4.Sm4;
import com.org.learning.crypto.symmetric.twofish.Twofish;
import com.org.learning.crypto.symmetric.aes.cfb.AesCfb;
import com.org.learning.crypto.symmetric.aes.ctr.AesCtr;
import com.org.learning.crypto.symmetric.aes.ecb.AesEcb;
import com.org.learning.crypto.symmetric.aes.gcm.AesGcm;
import com.org.learning.crypto.symmetric.aes.gcmsiv.AesGcmSiv;
import com.org.learning.crypto.symmetric.aes.ofb.AesOfb;
import com.org.learning.crypto.symmetric.blowfish.Blowfish;
import com.org.learning.crypto.symmetric.chacha20.ChaCha20Poly1305;
import com.org.learning.crypto.symmetric.chacha20.XChaCha20Poly1305;
import com.org.learning.crypto.symmetric.des.Des;
import com.org.learning.crypto.symmetric.rc4.Rc4;
import com.org.learning.crypto.symmetric.tripledes.TripleDes;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;

import javax.crypto.SecretKey;
import java.util.function.Predicate;
import java.util.stream.Stream;

import static com.org.learning.crypto.common.Bytes.utf8;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/** What every cipher must do, what only AEADs do, and what goes wrong without them. */
class SymmetricCipherContractTest {

    static Stream<SymmetricCipher> ciphers() {
        SecretKey aesKey = AesKeys.generate(256);
        return Stream.of(
                new AesEcb(aesKey), new AesCbc(aesKey), new AesCfb(aesKey), new AesOfb(aesKey), new AesCtr(aesKey),
                new AesGcm(aesKey), new AesGcmSiv(Bytes.random(32)), new AesCcm(Bytes.random(16)),
                new AesSiv(Bytes.random(64)),
                new ChaCha20Poly1305(Bytes.random(32)), new XChaCha20Poly1305(Bytes.random(32)),
                new XSalsa20Poly1305(Bytes.random(32)), new AsconAead128(Bytes.random(16)),
                new Camellia(Bytes.random(32)), new Sm4(Bytes.random(16)), new Twofish(Bytes.random(32)),
                new Rc4(Bytes.random(16)), new Blowfish(Bytes.random(16)), new Des(Bytes.random(8)),
                new TripleDes(Bytes.random(24)));
    }

    static Stream<Arguments> allCiphers() {
        return named(cipher -> true);
    }

    static Stream<Arguments> deterministicCiphers() {
        return named(cipher -> cipher instanceof AesEcb || cipher instanceof Rc4 || cipher instanceof AesSiv);
    }

    static Stream<Arguments> randomizedCiphers() {
        return named(cipher -> !(cipher instanceof AesEcb || cipher instanceof Rc4 || cipher instanceof AesSiv));
    }

    static Stream<Arguments> aeadCiphers() {
        return named(cipher -> cipher instanceof AeadCipher);
    }

    static Stream<Arguments> malleableStreamCiphers() {
        return named(cipher -> cipher instanceof AesCtr || cipher instanceof AesOfb
                || cipher instanceof AesCfb || cipher instanceof Rc4);
    }

    private static Stream<Arguments> named(Predicate<SymmetricCipher> filter) {
        return ciphers().filter(filter).map(cipher -> Arguments.of(cipher.algorithm(), cipher));
    }

    @ParameterizedTest(name = "{0}")
    @MethodSource("allCiphers")
    void decryptReversesEncryptForEveryLength(String name, SymmetricCipher cipher) {
        for (int length : new int[]{0, 1, 7, 8, 15, 16, 17, 31, 32, 33, 1_000}) {
            byte[] plaintext = Bytes.random(length);
            assertThat(cipher.decrypt(cipher.encrypt(plaintext))).as("length %d", length).isEqualTo(plaintext);
        }
    }

    @ParameterizedTest(name = "{0}")
    @MethodSource("randomizedCiphers")
    void aFreshIvMakesTheSameMessageEncryptDifferentlyEachTime(String name, SymmetricCipher cipher) {
        byte[] plaintext = utf8("attack at dawn");

        assertThat(cipher.encrypt(plaintext)).isNotEqualTo(cipher.encrypt(plaintext));
    }

    @ParameterizedTest(name = "{0}")
    @MethodSource("deterministicCiphers")
    void withoutAnIvRepeatedMessagesAreVisible(String name, SymmetricCipher cipher) {
        byte[] plaintext = utf8("attack at dawn");

        assertThat(cipher.encrypt(plaintext)).isEqualTo(cipher.encrypt(plaintext));
    }

    @ParameterizedTest(name = "{0}")
    @MethodSource("aeadCiphers")
    void aeadRejectsAChangeToAnyByteOfNonceCiphertextOrTag(String name, AeadCipher cipher) {
        // given
        byte[] associatedData = utf8("account-42");
        byte[] message = cipher.encrypt(utf8("transfer 100 to bob"), associatedData);

        // when / then
        for (int i = 0; i < message.length; i++) {
            byte[] tampered = Bytes.withBitFlipped(message, 8 * i);
            assertThatThrownBy(() -> cipher.decrypt(tampered, associatedData))
                    .as("flipped byte %d", i)
                    .isInstanceOf(CryptoException.class);
        }
    }

    @ParameterizedTest(name = "{0}")
    @MethodSource("aeadCiphers")
    void aeadRejectsDifferentAssociatedData(String name, AeadCipher cipher) {
        byte[] message = cipher.encrypt(utf8("transfer 100 to bob"), utf8("account-42"));

        assertThatThrownBy(() -> cipher.decrypt(message, utf8("account-43"))).isInstanceOf(CryptoException.class);
    }

    @ParameterizedTest(name = "{0}")
    @MethodSource("malleableStreamCiphers")
    void withoutAuthenticationFlippedCiphertextBitsFlipThePlaintextSilently(String name, SymmetricCipher cipher) {
        // given
        byte[] plaintext = utf8("amount=100");
        byte[] message = cipher.encrypt(plaintext);
        int ivLength = message.length - plaintext.length;

        // when: '1' ^ '9' = 0x08, so flip bit 3 of the byte under the '1'
        byte[] tampered = Bytes.withBitFlipped(message, 8 * (ivLength + 7) + 3);

        // then: no error, a different amount
        assertThat(Bytes.utf8String(cipher.decrypt(tampered))).isEqualTo("amount=900");
    }
}
